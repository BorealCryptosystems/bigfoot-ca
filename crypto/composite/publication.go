// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"math/big"
	"slices"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
)

// RevocationTarget binds a public serial to one authenticated issuing key.
// It grants no authentication, renewal or signing rights.
type RevocationTarget struct {
	issuer                pathSignedCertificate
	childView, issuerView pathCertificate
	issuerID, serial      string
	validUntil            time.Time
}

func (t *RevocationTarget) Serial() string       { return t.serial }
func (t *RevocationTarget) IssuerSHA256() string { return t.issuerID }

// AllowsDistributionPoint checks an explicitly selected location against the
// authenticated leaf. It does not fetch a URL or authorize client credentials.
func (t *RevocationTarget) AllowsDistributionPoint(location string) bool {
	return t != nil && t.childView.directCRLCompatible && location != "" &&
		slices.Contains(t.childView.crlDistributionPoints, location)
}

// VerifyRevocationTarget verifies the leaf-first path under explicit roots.
// Only the leaf may have expired. Check an expired leaf at its signed expiry,
// and require every CA in that exact path to be valid now as well.
func VerifyRevocationTarget(chain, roots []*x509.Certificate, now time.Time) (*RevocationTarget, error) {
	if now.IsZero() || len(chain) == 0 || len(chain) > MaxTransportCertificates || len(roots) == 0 || len(roots) > MaxTransportCertificates {
		return nil, ErrChain
	}
	path := make([][]byte, len(chain))
	total := 0
	for i, cert := range chain {
		if cert == nil || len(cert.Raw) == 0 || len(cert.Raw) > MaxTransportChainDERBytes-total {
			return nil, ErrChain
		}
		total += len(cert.Raw)
		path[len(chain)-1-i] = bytes.Clone(cert.Raw)
	}
	leaf, err := x509.ParseCertificate(path[len(path)-1])
	if err != nil || leaf.IsCA || leaf.SerialNumber == nil || leaf.SerialNumber.Sign() <= 0 || now.Before(leaf.NotBefore) {
		return nil, ErrChain
	}
	at := now
	if at.After(leaf.NotAfter) {
		at = leaf.NotAfter
	}
	_, kemErr := mlkem.ParseSPKI(leaf.RawSubjectPublicKeyInfo)
	var selected *RevocationTarget
	for _, root := range roots {
		if root == nil || len(root.Raw) == 0 || len(root.Raw) > MaxTransportChainDERBytes {
			continue
		}
		anchor := bytes.Clone(root.Raw)
		remaining := path
		if bytes.Equal(path[0], anchor) {
			remaining = path[1:]
		}
		if len(remaining) == 0 {
			continue
		}
		issuer := anchor
		if len(remaining) > 1 {
			issuer = remaining[len(remaining)-2]
		}
		target := &RevocationTarget{serial: leaf.SerialNumber.String(), issuerID: fmt.Sprintf("%x", sha256.Sum256(issuer))}
		check := func(i int, certs []pathSignedCertificate, views []pathCertificate) error {
			if i < 1 || i >= len(views) || !views[i-1].validAt(now) {
				return ErrChain
			}
			if target.validUntil.IsZero() || views[i-1].notAfter.Before(target.validUntil) {
				target.validUntil = views[i-1].notAfter
			}
			if i == len(views)-1 {
				target.issuer = certs[i-1]
				target.childView = views[i]
				target.issuerView = views[i-1]
			}
			return nil
		}
		if kemErr == nil {
			owned := make([]*x509.Certificate, len(path))
			for i, der := range path {
				owned[len(path)-1-i] = &x509.Certificate{Raw: der}
			}
			err = verifyKEMPath(owned, []*x509.Certificate{{Raw: anchor}}, at, check)
		} else {
			options := ChainOptions{Time: at, Purpose: x509.ExtKeyUsageAny, DERLimits: kemLimits(), MaxCertificates: MaxTransportCertificates, MaxCRLs: 1, MaxPolicyWork: 10000, MaxNameWork: 10000}
			_, err = verifyPathNodes(anchor, remaining, options, pathRevocation, true, true, check)
		}
		if err != nil {
			continue
		}
		if selected != nil && selected.issuerID != target.issuerID {
			return nil, ErrChain
		}
		selected = target
	}
	if selected == nil {
		return nil, ErrChain
	}
	return selected, nil
}

// Publication reports only a specific authenticated complete direct CRL.
// Absence says nothing about a later or pending revocation decision.
type Publication struct {
	Number            string `json:"number"`
	DistributionPoint string `json:"distributionPoint"`
	Present           bool   `json:"present"`
}

// CheckPublication verifies the exact leaf, issuer and distribution scope.
// A non-nil minimum is the lowest CRL number already known for that scope.
// No URL from a certificate or CRL is fetched by this method.
func (t *RevocationTarget) CheckPublication(der []byte, now time.Time, minimum *big.Int) (*Publication, error) {
	if t == nil || now.IsZero() || now.After(t.validUntil) || !t.issuerView.validAt(now) || !t.childView.directCRLCompatible ||
		len(der) == 0 || len(der) > MaxCompositeCRLDERBytes {
		return nil, ErrChain
	}
	limits := kemLimits()
	limits.MaxBytes = MaxCompositeCRLDERBytes
	opts := ChainOptions{Time: now, DERLimits: limits, MaxCRLs: 1}
	simple := t.issuer.subjectProfile() == 0
	view, err := readPathCRLForMode(der, opts, simple)
	if err != nil || !view.versionTwo || !now.Before(view.nextUpdate) || view.number == nil || view.number.Sign() < 0 ||
		minimum != nil && (minimum.Sign() < 0 || view.number.Cmp(minimum) < 0) || view.idp == nil || len(view.idp.names) != 1 {
		return nil, ErrChain
	}
	point := string(view.idp.names[0].value)
	if point == "" || !slices.Contains(t.childView.crlDistributionPoints, point) {
		return nil, ErrChain
	}
	status, err := directCRLStatusFromView(view, t.childView, t.issuerView, t.issuer, opts, simple)
	if err != nil || status == RevocationUnknown {
		return nil, ErrChain
	}
	return &Publication{Number: view.number.String(), DistributionPoint: point, Present: status == RevocationRevoked}, nil
}
