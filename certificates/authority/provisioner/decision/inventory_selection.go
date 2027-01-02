// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package decision

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/csv"
	"encoding/hex"
	"errors"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/compositekem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
)

// InventoryRow describes a single previously verified Bigfoot receipt.
// Callers must scope and authorize the snapshot, resolve the issuer, group
// and public dependencies and exclude third-party and uncommitted results.
// No method in this package is an importer or a certificate verifier.
type InventoryRow struct {
	CRLIdentifier    string
	DER              []byte
	Authority        string
	Group            string
	GroupName        string
	Origin           string
	OriginName       string
	ReturnOrigin     string
	ReturnOriginName string
	Provisioner      string
	Protocol         string
	Issuer           string
	Generation       string
	Path             string
	Subject          Algorithm
	Signer           Algorithm
	Uses             []CryptoUse
	Revoked          bool
	Incomplete       bool
	Rules            PopulationRules
	// IssuedAt is optional. NotBefore can be backdated and is not a
	// substitute for an unknown recorded issuance time.
	IssuedAt time.Time
}

// SelectionFilter is a tagged union. Exactly one field must be present.
// Empty selectors never mean "all".
type SelectionFilter struct {
	Thumbprint string `json:"thumbprint,omitempty"`
	CSV        string `json:"csv,omitempty"`
	Expression string `json:"expression,omitempty"`
}

// SelectionReport describes a preview. Never apply a partial result when
// Finish returns an error. Unknown entries include any outside read scope.
type SelectionReport struct {
	Unknown      []string `json:"unknown,omitempty"`
	Duplicates   []string `json:"duplicates,omitempty"`
	InvalidLines []int    `json:"invalidLines,omitempty"`
	Matched      int      `json:"matched"`
}

// ErrSelection is a redacted diagnostic for malformed or incomplete input.
var ErrSelection = errors.New("invalid or incomplete certificate selection")

// SelectionMatcher processes a single authorized snapshot in deterministic
// scan order. It has mutable counts and is not shared by concurrent scans.
type SelectionMatcher struct {
	at         time.Time
	authority  string
	started    bool
	wanted     map[string]bool
	expression *predicate
	matched    map[string]bool
	serials    map[string]string
	report     SelectionReport
	failed     bool
}

type inventoryEntry struct {
	row           InventoryRow
	cert          *x509.Certificate
	fingerprint   string
	key           string
	status        string
	signatureHash string
}

func inventoryAlgorithm(spki []byte) (Algorithm, error) {
	if k, err := mlkem.ParseSPKI(spki); err == nil {
		return Algorithm{Name: string(k.Profile())}, nil
	}
	if k, err := compositekem.ParseSPKI(spki); err == nil {
		return Algorithm{Name: string(k.Profile())}, nil
	}
	_, a, err := ParseSigningKey(spki)
	return a, err
}

func readEntry(row InventoryRow, at time.Time) (inventoryEntry, error) {
	var zero inventoryEntry
	const maxLeaf = 1 << 20 // same public DER bound as issuer registry
	if !validTime(at) || len(row.DER) == 0 || len(row.DER) > maxLeaf ||
		!identifier(row.Group) || !identifier(row.Authority) ||
		row.Rules.Policy != nil && row.Rules.Policy.Group != row.Group {
		return zero, ErrSelection
	}
	cert, err := x509.ParseCertificate(row.DER)
	if err != nil {
		cert, err = composite.ParseMixedCertificate(row.DER, composite.DERLimits{MaxBytes: maxLeaf, MaxDepth: 32, MaxElements: 10000})
	}
	if err != nil || cert.IsCA || cert.SerialNumber == nil || cert.SerialNumber.Sign() <= 0 {
		return zero, ErrSelection
	}
	algorithm, err := inventoryAlgorithm(cert.RawSubjectPublicKeyInfo)
	if err != nil || row.Subject != (Algorithm{}) && row.Subject != algorithm {
		return zero, ErrSelection
	}
	row.Subject = algorithm
	key, err := identity.ParseSPKI(cert.RawSubjectPublicKeyInfo)
	if err != nil {
		return zero, ErrSelection
	}
	status := "valid"
	switch {
	case row.Revoked:
		status = "revoked"
	case at.Before(cert.NotBefore):
		status = "future"
	case at.After(cert.NotAfter):
		status = "expired"
	}
	hash := sha256.Sum256(row.DER)
	keyHash := key.Digest()
	return inventoryEntry{
		row: row, cert: cert, status: status,
		fingerprint: hex.EncodeToString(hash[:]), key: hex.EncodeToString(keyHash[:]),
		signatureHash: signatureHash(cert, row.Signer),
	}, nil
}

// LifetimeSeconds returns the public certificate interval in whole
// seconds, even for lifetimes beyond the range of a Go duration.
func (row InventoryRow) LifetimeSeconds(at time.Time) (int64, error) {
	e, err := readEntry(row, at)
	if err != nil {
		return 0, err
	}
	return e.cert.NotAfter.Unix() - e.cert.NotBefore.Unix(), nil
}

// CompileSelection validates a privileged selector. CSV consists of one
// certificate SHA-256 per record, optionally headed by "thumbprint".
func CompileSelection(q SelectionFilter, at time.Time) (*SelectionMatcher, error) {
	if !validTime(at) {
		return nil, ErrSelection
	}
	m := &SelectionMatcher{at: at.UTC(), matched: make(map[string]bool)}
	switch {
	case q.Expression != "" && q.Thumbprint == "" && q.CSV == "":
		expr, err := parseExpression(q.Expression)
		if err != nil {
			return nil, err
		}
		m.expression = expr
		m.serials = make(map[string]string)
		expr.trackSerials(m.serials)
	case q.CSV != "" && q.Expression == "" && q.Thumbprint == "":
		m.wanted = make(map[string]bool)
		input := csv.NewReader(strings.NewReader(q.CSV))
		input.FieldsPerRecord = -1
		duplicates := make(map[string]bool)
		for record := 0; ; record++ {
			fields, err := input.Read()
			if err == io.EOF {
				break
			}
			if err != nil || len(fields) == 0 {
				return nil, ErrSelection
			}
			if record == 0 && len(fields) == 1 && fields[0] == "thumbprint" {
				continue
			}
			print := strings.ToLower(fields[0])
			if len(fields) != 1 || !exactFingerprint(print) {
				line, _ := input.FieldPos(0)
				m.report.InvalidLines = append(m.report.InvalidLines, line)
				continue
			}
			if _, ok := m.wanted[print]; ok && !duplicates[print] {
				duplicates[print] = true
				m.report.Duplicates = append(m.report.Duplicates, print)
			}
			m.wanted[print] = false
		}
		if len(m.wanted) == 0 && len(m.report.InvalidLines) == 0 {
			return nil, ErrSelection
		}
	case q.Thumbprint != "" && q.Expression == "" && q.CSV == "":
		print := strings.ToLower(q.Thumbprint)
		if !exactFingerprint(print) {
			return nil, ErrSelection
		}
		m.wanted = map[string]bool{print: false}
	default:
		return nil, ErrSelection
	}
	return m, nil
}

// Match selects each DER at most once. A match is informational and cannot
// confer a right to move or reactivate an expired or revoked certificate.
func (m *SelectionMatcher) Match(row InventoryRow) (bool, error) {
	if m == nil || m.failed {
		return false, ErrSelection
	}
	e, err := readEntry(row, m.at)
	if err != nil || m.started && m.authority != row.Authority {
		m.failed = true
		return false, ErrSelection
	}
	m.started = true
	m.authority = row.Authority
	if len(m.serials) > 0 {
		for _, key := range e.values("serial") {
			if old, selected := m.serials[key]; selected {
				if old != "" && old != e.fingerprint {
					m.failed = true
					return false, ErrSelection
				}
				m.serials[key] = e.fingerprint
			}
		}
	}
	if m.matched[e.fingerprint] {
		return false, nil
	}
	if m.wanted != nil {
		if _, ok := m.wanted[e.fingerprint]; !ok {
			return false, nil
		}
		m.wanted[e.fingerprint] = true
	} else if m.expression == nil || m.expression.eval(e, m.at) != isTrue {
		return false, nil
	}
	m.matched[e.fingerprint] = true
	m.report.Matched++
	return true, nil
}

// Finish checks the exact requested set. Failure invalidates the whole
// selection, including rows already observed as individual matches.
func (m *SelectionMatcher) Finish() (SelectionReport, error) {
	if m == nil || m.failed || m.wanted == nil && m.expression == nil {
		return SelectionReport{}, ErrSelection
	}
	report := m.report
	report.InvalidLines = slices.Clone(report.InvalidLines)
	report.Duplicates = slices.Clone(report.Duplicates)
	for print, matched := range m.wanted {
		if !matched {
			report.Unknown = append(report.Unknown, print)
		}
	}
	slices.Sort(report.Unknown)
	if len(report.Unknown) != 0 || len(report.InvalidLines) != 0 {
		return report, ErrSelection
	}
	return report, nil
}
