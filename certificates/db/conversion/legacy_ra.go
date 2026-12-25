// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package conversion

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ra"
)

// These are the persisted journal records, not live API response bodies.
// A frozen witness must already agree. Never call the live recovery routine,
// complete an unfinished intent or treat a reservation as a rejection.
type legacyRAHead struct {
	Authority   string `json:"authority"`
	Generation  string `json:"generation"`
	Provisioner string `json:"provisioner"`
	Count       int    `json:"count"`
}

type legacyRAOperation struct {
	Receipt      ra.Receipt `json:"receipt"`
	Phase        string     `json:"phase"`
	Reservation  string     `json:"reservation,omitempty"`
	TokenHash    string     `json:"tokenHash"`
	PolicyHash   string     `json:"policySHA256,omitempty"`
	ApprovalHash string     `json:"approvalSHA256,omitempty"`
}

func legacyRAHash(value string) bool {
	if len(value) != 43 {
		return false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(value)
	return err == nil && len(raw) == 32 && base64.RawURLEncoding.EncodeToString(raw) == value
}

func (s *sourceSnapshot) checkRA(witness sourceRows) bool {
	main := s.Rows[legacyRoles]
	independent := witness[legacyRoles]
	raw := main["ra1:head"]
	var h legacyRAHead
	if len(witness) != 1 || len(raw) > 4096 || !bytes.Equal(raw, independent["ra1:head"]) ||
		!legacyDecode(raw, &h) || h.Authority != s.Authority.String() || h.Provisioner == "" ||
		!legacyRAHash(h.Generation) || h.Count != len(independent)-1 {
		return false
	}
	// Every accepted row consumes a unique main-store key. Count equality
	// rejects stray markers, hidden operations and a dangling prepared move.
	expected := 2
	consumed := make(map[string]bool)
	for _, key := range slices.Sorted(maps.Keys(independent)) {
		if key == "ra1:head" {
			continue
		}
		wire := main[key]
		var op legacyRAOperation
		if !strings.HasPrefix(key, "ra1:o:") || len(wire) > ra.MaxReceipt ||
			ra.Fingerprint(wire) != string(independent[key]) || !legacyDecode(wire, &op) {
			return false
		}
		r := op.Receipt
		token := "ra1:j:" + op.TokenHash
		if key != "ra1:o:"+r.ID || !legacyRAHash(r.ID) || !legacyRAHash(op.TokenHash) ||
			consumed[token] || string(main[token]) != r.ID || !s.legacyRAEvidence(op, h) {
			return false
		}
		consumed[token] = true
		expected += 2
		if r.State == "ISSUED" {
			owner := "ra1:s:" + r.Serial
			if consumed[owner] || string(main[owner]) != r.ID {
				return false
			}
			consumed[owner] = true
			expected++
		}
		s.RA = append(s.RA, r)
	}
	return len(main) == expected
}

func (s *sourceSnapshot) legacyRAEvidence(op legacyRAOperation, h legacyRAHead) bool {
	r := op.Receipt
	at, err := time.Parse(time.RFC3339, r.At)
	if err != nil || at.UTC().Format(time.RFC3339) != r.At || op.Phase != "complete" || r.Version != 1 ||
		r.Authority != h.Authority || r.Provisioner != h.Provisioner || r.Owner == "" || r.Module == "" ||
		r.Profile != "classic" || r.CRL != nil || !legacyRAHash(r.Digest) || !legacyRAHash(r.Issuer) ||
		!legacyRAHash(op.PolicyHash) {
		return false
	}
	if r.State == "REVOKED" {
		rev, ok := s.Revocations[r.Serial]
		return ok && r.Action == "REVOKE" && r.Revision == 1 && r.Reason == rev.ReasonCode &&
			r.CSR == "" && len(r.Chain) == 0 && r.Rejection == "" && op.Reservation == "" &&
			rev.ProvisionerID == r.Provisioner && rev.RevokedAt.Equal(at) &&
			r.Leaf == ra.Fingerprint(s.Certificates[r.Serial]) &&
			op.ApprovalHash == ra.Fingerprint(s.Rows["revoked_x509_certs"][r.Serial])
	}
	if r.Action != "ISSUE" && r.Action != "REPLACE" && r.Action != "REKEY" ||
		!legacyRAHash(r.CSR) || !legacySerial(op.Reservation) || r.Reason != 0 {
		return false
	}
	if r.State == "REJECTED" {
		return r.Rejection == "NOT_SIGNED" && r.Revision == 2 && op.ApprovalHash == "" &&
			r.Serial == "" && r.Leaf == "" && len(r.Chain) == 0
	}
	meta := s.Metadata[r.Serial]
	if r.State != "ISSUED" || r.Revision != 3 || r.Rejection != "" || !legacyRAHash(op.ApprovalHash) ||
		r.Serial != op.Reservation || len(r.Chain) < 2 || len(r.Chain) > 16 ||
		meta.Provisioner == nil || meta.Provisioner.ID != r.Provisioner ||
		r.Leaf != ra.Fingerprint(s.Certificates[r.Serial]) {
		return false
	}
	var prior *x509.Certificate
	for i, wire := range r.Chain {
		raw, err := base64.RawURLEncoding.Strict().DecodeString(wire)
		if err != nil || base64.RawURLEncoding.EncodeToString(raw) != wire ||
			i == 0 && !bytes.Equal(raw, s.Certificates[r.Serial]) || i == 1 && ra.Fingerprint(raw) != r.Issuer {
			return false
		}
		cert, err := x509.ParseCertificate(raw)
		if err != nil || prior != nil && prior.CheckSignatureFrom(cert) != nil {
			return false
		}
		prior = cert
	}
	return true
}
