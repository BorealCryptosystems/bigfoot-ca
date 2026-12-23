// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package ra defines the version-one contract for a single RA submission
// followed only by authenticated observations.
package ra

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"math/big"
	"strconv"
	"time"
)

const (
	SignPath          = "/1.0/ra/sign"
	RevokePath        = "/1.0/ra/revoke"
	ReadPath          = "/1.0/ra/operations"
	IDHeader          = "Bigfoot-Operation-ID"
	ProvisionerHeader = "Bigfoot-Provisioner-ID"
	DigestHeader      = "Bigfoot-Request-SHA256"
	MaxRequest        = 64 << 10
	MaxReceipt        = 48 << 10
)

type Request struct {
	Action    string `json:"action"`
	Module    string `json:"module"`
	CSR       string `json:"csr,omitempty"`
	Previous  string `json:"previousSHA256,omitempty"`
	Serial    string `json:"serial,omitempty"`
	Passive   bool   `json:"passive,omitempty"`
	Reason    int    `json:"reasonCode,omitempty"`
	NotBefore string `json:"notBefore,omitempty"`
	NotAfter  string `json:"notAfter,omitempty"`
}

type Scope struct {
	Authority   string
	Owner       string
	Provisioner string
	Profile     string
	Issuer      string
}

type Receipt struct {
	Version     int          `json:"version"`
	Revision    int          `json:"revision"`
	State       string       `json:"state"`
	ID          string       `json:"operationID"`
	Digest      string       `json:"requestSHA256"`
	Authority   string       `json:"authority"`
	Owner       string       `json:"owner"`
	Provisioner string       `json:"provisioner"`
	Module      string       `json:"module"`
	Profile     string       `json:"profile"`
	Issuer      string       `json:"issuerSHA256"`
	Action      string       `json:"action"`
	CSR         string       `json:"csrSHA256,omitempty"`
	Serial      string       `json:"serial,omitempty"`
	Leaf        string       `json:"leafSHA256,omitempty"`
	Chain       []string     `json:"chain,omitempty"`
	At          string       `json:"at,omitempty"`
	Reason      int          `json:"reasonCode,omitempty"`
	Rejection   string       `json:"rejection,omitempty"`
	CRL         *Publication `json:"crl,omitempty"`
}

type Publication struct {
	State      string `json:"state"`
	Observed   string `json:"observedAt"`
	Number     string `json:"number,omitempty"`
	Digest     string `json:"sha256,omitempty"`
	ThisUpdate string `json:"thisUpdate,omitempty"`
	NextUpdate string `json:"nextUpdate,omitempty"`
}

var errRequest = errors.New("invalid RA request")
var encoding = base64.RawURLEncoding.Strict()

func Fingerprint(raw []byte) string {
	d := sha256.Sum256(raw)
	return encoding.EncodeToString(d[:])
}

func octets(value string) ([]byte, error) {
	b, e := encoding.DecodeString(value)
	if e != nil || len(b) != 32 || len(value) != 43 {
		return nil, errRequest
	}
	return b, nil
}

func validSerial(s string) bool {
	if len(s) > 48 {
		return false
	}
	n, ok := new(big.Int).SetString(s, 10)
	return ok && n.Sign() > 0 && n.BitLen() <= 159 && n.String() == s
}

func timestamp(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	t, e := time.Parse(time.RFC3339, s)
	if e != nil || t.IsZero() || s != t.UTC().Format(time.RFC3339) {
		return time.Time{}, errRequest
	}
	return t, nil
}

func (r Request) certificateRequest() (*x509.CertificateRequest, error) {
	b, e := encoding.DecodeString(r.CSR)
	if e != nil || encoding.EncodeToString(b) != r.CSR || len(b) > MaxRequest/2 {
		return nil, errRequest
	}
	csr, e := x509.ParseCertificateRequest(b)
	if e != nil || !bytes.Equal(csr.Raw, b) {
		return nil, errRequest
	}
	// The RA contract admits classical subject signatures only. Newly
	// supported X.509 algorithms must not implicitly widen the RA service.
	switch csr.PublicKeyAlgorithm {
	case x509.RSA, x509.ECDSA, x509.Ed25519:
	default:
		return nil, errRequest
	}
	if csr.CheckSignature() != nil {
		return nil, errRequest
	}
	return csr, nil
}

// Digest binds every accepted request field to the authority, owner and operation.
// All fields are separately length-prefixed. Optional fields carry a presence byte.
func (s Scope) Digest(id string, r Request) (string, error) {
	raw, e := octets(id)
	if e != nil || s.Authority == "" || s.Owner == "" || s.Provisioner == "" || s.Profile != "classic" || r.Module == "" {
		return "", errRequest
	}
	issuer, e := octets(s.Issuer)
	if e != nil {
		return "", e
	}
	var b []byte
	add := func(field []byte) { b = binary.BigEndian.AppendUint32(b, uint32(len(field))); b = append(b, field...) }
	text := func(v string) { add([]byte(v)) }
	optional := func(v []byte) {
		if len(v) == 0 {
			add([]byte{0})
			return
		}
		add(append([]byte{1}, v...))
	}
	text("bigfoot-ra-v1")
	text(s.Authority)
	text(s.Owner)
	text(r.Module)
	add(raw)
	text(s.Provisioner)
	text(r.Action)
	text(s.Profile)
	add(issuer)
	var previous []byte
	if r.Action != "ISSUE" {
		if !validSerial(r.Serial) {
			return "", errRequest
		}
		previous, e = octets(r.Previous)
		if e != nil {
			return "", e
		}
	} else if r.Serial != "" || r.Previous != "" {
		return "", errRequest
	}
	optional(previous)
	switch r.Action {
	case "ISSUE", "REPLACE", "REKEY":
		if r.Passive || r.Reason != 0 {
			return "", errRequest
		}
		if r.Action != "ISSUE" {
			text(r.Serial)
		}
		csr, e := r.certificateRequest()
		if e != nil {
			return "", e
		}
		fp := sha256.Sum256(csr.Raw)
		add(fp[:])
		start, e := timestamp(r.NotBefore)
		if e != nil {
			return "", e
		}
		end, e := timestamp(r.NotAfter)
		if e != nil || !end.IsZero() && !start.Before(end) {
			return "", errRequest
		}
		optional([]byte(r.NotBefore))
		optional([]byte(r.NotAfter))
		optional(nil) // templateData is not accepted in this version.
	case "REVOKE":
		if !r.Passive || r.CSR != "" || r.NotBefore != "" || r.NotAfter != "" || r.Reason < 0 || r.Reason > 10 || r.Reason == 7 || r.Reason == 8 {
			return "", errRequest
		}
		text(r.Serial)
		add([]byte{1})
		text(strconv.Itoa(r.Reason))
		empty := sha256.Sum256(nil)
		add(empty[:])
	default:
		return "", errRequest
	}
	return Fingerprint(b), nil
}
