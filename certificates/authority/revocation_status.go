// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

// applyDistributionPoint binds native issuances to the distribution scope
// signed into this issuer's CRLs. A raw extension would override the template.
func (a *Authority) applyDistributionPoint(leaf *x509.Certificate) error {
	if a.config == nil || !a.config.CRL.IsEnabled() {
		return nil
	}
	for _, ext := range leaf.ExtraExtensions {
		if ext.Id.Equal([]int{2, 5, 29, 31}) {
			return errors.New("raw distribution point override")
		}
	}
	point := a.config.CRL.IDPurl
	if point == "" {
		point = a.config.Audience("/1.0/crl")[0]
	}
	if !slices.Contains(leaf.CRLDistributionPoints, point) {
		leaf.CRLDistributionPoints = append(slices.Clone(leaf.CRLDistributionPoints), point)
	}
	return nil
}

// RevocationQuery identifies one certificate in one authority generation.
type RevocationQuery struct {
	AuthorityID  string `json:"authorityId"`
	IssuerSHA256 string `json:"issuerSHA256"`
	Serial       string `json:"serial"`
}

// Validate permits only canonical decimal serials (RFC 5280, at most 20
// octets), lower-case DER SHA-256 pins and a bounded authority identifier.
func (q RevocationQuery) Validate() error {
	invalid := errors.New("invalid authority, issuer fingerprint or serial")
	if q.AuthorityID == "" || len(q.AuthorityID) > 512 || strings.TrimSpace(q.AuthorityID) != q.AuthorityID ||
		!utf8.ValidString(q.AuthorityID) || strings.IndexFunc(q.AuthorityID, unicode.IsControl) >= 0 ||
		len(q.IssuerSHA256) != 64 || len(q.Serial) == 0 || len(q.Serial) > 49 {
		return invalid
	}
	if _, err := hex.DecodeString(q.IssuerSHA256); err != nil || strings.ToLower(q.IssuerSHA256) != q.IssuerSHA256 {
		return invalid
	}
	sn, ok := new(big.Int).SetString(q.Serial, 10)
	if !ok || sn.Sign() <= 0 || sn.BitLen() > 159 || sn.String() != q.Serial {
		return invalid
	}
	return nil
}

// RevocationReport describes a durable decision and, independently, an
// authenticated snapshot in the issuer's distribution store.
type RevocationReport struct {
	RevocationQuery
	State       string                 `json:"state"`
	Publication *composite.Publication `json:"publication,omitempty"`
}

const (
	RevocationUnknown     = "UNKNOWN"
	RevocationNotFound    = "NOT_FOUND"
	RevocationNotRecorded = "NOT_REVOKED_IN_STORE"
	RevocationRecorded    = "REVOKED"
	RevocationPublished   = "PUBLISHED"
)

func (a *Authority) RevocationStatus(q RevocationQuery) (*RevocationReport, error) {
	store, ok := a.db.(*db.DB)
	if a.mtcRole || !ok {
		return nil, errors.New("revocation status unavailable")
	}
	return ReadRevocationStatus(store, q, a.GetID(), a.GetIntermediateCertificates(), a.GetRootCertificates(), a.config.CRL.IsEnabled())
}

// ReadRevocationStatus is shared by the authorized administrative read and
// the offline operator. The caller obtains identity and trust independently
// from the configured authority, never from the incoming query.
func ReadRevocationStatus(store *db.DB, q RevocationQuery, id string, issuers, roots []*x509.Certificate, publicationEnabled bool) (*RevocationReport, error) {
	if q.Validate() != nil || q.AuthorityID != id || len(issuers) == 0 || issuers[0] == nil || fmt.Sprintf("%x", sha256.Sum256(issuers[0].Raw)) != q.IssuerSHA256 {
		return nil, errors.New("revocation scope unavailable")
	}
	report := &RevocationReport{RevocationQuery: q, State: RevocationUnknown}
	cert, record, err := store.RevocationRecords(q.Serial)
	if err != nil {
		return report, nil
	}
	if cert == nil {
		report.State = RevocationNotFound
		return report, nil
	}
	now := time.Now()
	target, err := composite.VerifyRevocationTarget(append([]*x509.Certificate{cert}, issuers...), roots, now)
	if err != nil || target.IssuerSHA256() != q.IssuerSHA256 {
		return report, nil
	}
	report.State = RevocationNotRecorded
	if record != nil {
		report.State = RevocationRecorded
	}
	if !publicationEnabled {
		return report, nil
	}
	list, err := store.ReadClassicCRLBounded()
	if err != nil || list == nil || list.Number < 0 || !list.ExpiresAt.After(now) {
		return report, nil
	}
	publication, err := target.CheckPublication(list.DER, now, big.NewInt(list.Number))
	if err != nil || publication.Number != fmt.Sprint(list.Number) {
		return report, nil
	}
	if publication.Present {
		if record == nil {
			report.State = RevocationUnknown
			return report, nil
		}
		report.State = RevocationPublished
	}
	report.Publication = publication
	return report, nil
}
