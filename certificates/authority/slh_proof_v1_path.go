// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"bytes"
	"crypto/x509"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

// slhProofV1Anchors contains current trusted roots. An external context is
// keyed by the stable ID of its authorizing X5C provisioner. These roots are
// policy inputs, never copied from the certificate index being evaluated.
type slhProofV1Anchors struct {
	local    [][]byte
	external map[string][][]byte
}

type slhProofV1PathResult struct {
	leaf          *x509.Certificate
	issuerDER     []byte
	origin        db.SLHProofCertificateOrigin
	provisionerID string
}

type slhProofPathUse uint8

const (
	slhProofAuthentication slhProofPathUse = iota
	slhProofRenewal
)

// validateSLHProofV1StoredPath revalidates every indexed issuer path against
// current anchors and the route's purpose/time. A cache hit grants no right.
// Revocation, provisioner rights, signed claim comparison and replay
// reservation remain the caller's responsibility. A malformed path fails
// closed even if another path is valid; two valid authorization contexts are
// ambiguous. The returned leaf belongs to a verified path.
func validateSLHProofV1StoredPath(record *db.SLHProofCertificateRecord,
	anchors slhProofV1Anchors, policy config.SLHProofPolicy,
	options composite.ChainOptions,
) (slhProofV1PathResult, error) {
	return validateSLHProofV1StoredPathForUse(record, anchors, policy,
		options, slhProofAuthentication)
}

func validateSLHProofV1StoredRenewalPath(record *db.SLHProofCertificateRecord,
	anchors slhProofV1Anchors, policy config.SLHProofPolicy,
	options composite.ChainOptions,
) (slhProofV1PathResult, error) {
	return validateSLHProofV1StoredPathForUse(record, anchors, policy,
		options, slhProofRenewal)
}

func validateSLHProofV1StoredPathForUse(record *db.SLHProofCertificateRecord,
	anchors slhProofV1Anchors, policy config.SLHProofPolicy,
	options composite.ChainOptions, use slhProofPathUse,
) (slhProofV1PathResult, error) {
	invalid := errors.New("SLH proof certificate path is invalid")
	if record == nil || len(record.LeafDER) == 0 || len(record.Chains) == 0 ||
		policy.CertificateDERBytes <= 0 || policy.ChainDERBytes <= 0 ||
		policy.MaxCertificates <= 0 ||
		int64(len(record.LeafDER)) > policy.CertificateDERBytes ||
		options.Time.IsZero() || options.DERLimits.MaxBytes <= 0 ||
		options.MaxCertificates < 2 ||
		use != slhProofAuthentication && use != slhProofRenewal ||
		use == slhProofAuthentication &&
			options.Purpose == x509.ExtKeyUsageAny ||
		use == slhProofRenewal &&
			options.Purpose != x509.ExtKeyUsageAny {
		return slhProofV1PathResult{}, invalid
	}
	var selected slhProofV1PathResult
	valid := false
	for _, path := range record.Chains {
		if len(path.IssuerDER) > policy.MaxCertificates {
			return slhProofV1PathResult{}, invalid
		}
		for _, issuer := range path.IssuerDER {
			if len(issuer) == 0 || int64(len(issuer)) > policy.CertificateDERBytes {
				return slhProofV1PathResult{}, invalid
			}
		}
		var roots [][]byte
		switch path.Origin {
		case db.SLHProofLocalCertificate:
			roots = anchors.local
		case db.SLHProofExternalCertificate:
			if path.ProvisionerID == "" {
				return slhProofV1PathResult{}, invalid
			}
			roots = anchors.external[path.ProvisionerID]
		default:
			return slhProofV1PathResult{}, invalid
		}
		if len(roots) == 0 {
			continue
		}
		for _, root := range roots {
			pathDER, err := slhProofV1BoundedPath(record.LeafDER,
				path.IssuerDER, root, policy)
			if err != nil {
				return slhProofV1PathResult{}, invalid
			}
			if len(pathDER)+1 > options.MaxCertificates {
				return slhProofV1PathResult{}, invalid
			}
			leaf, err := verifySLHProofV1Path(root, pathDER, options, use)
			if err != nil || leaf == nil ||
				!bytes.Equal(leaf.Raw, record.LeafDER) {
				continue
			}
			if valid && (selected.origin != path.Origin ||
				selected.provisionerID != path.ProvisionerID) {
				return slhProofV1PathResult{}, errors.New(
					"SLH proof certificate has ambiguous authorization contexts")
			}
			selected = slhProofV1PathResult{
				leaf:   leaf,
				origin: path.Origin, provisionerID: path.ProvisionerID,
			}
			if len(path.IssuerDER) > 0 {
				selected.issuerDER = bytes.Clone(path.IssuerDER[0])
			} else {
				selected.issuerDER = bytes.Clone(root)
			}
			valid = true
		}
	}
	if !valid {
		return slhProofV1PathResult{}, invalid
	}
	return selected, nil
}

func verifySLHProofV1Path(root []byte, path [][]byte,
	options composite.ChainOptions, use slhProofPathUse,
) (*x509.Certificate, error) {
	if use != slhProofAuthentication && use != slhProofRenewal {
		return nil, errors.New("SLH proof path use is invalid")
	}
	if len(path) > 0 && composite.HasRFC10073CertificateSignature(path[len(path)-1]) {
		var verified []*x509.Certificate
		var err error
		if use == slhProofRenewal {
			verified, err = composite.VerifyMixedChainForRenewalWithoutRevocation(root, path, options)
		} else {
			verified, err = composite.VerifyMixedChainWithoutRevocation(root, path, options)
		}
		if err != nil || len(verified) != len(path)+1 || verified[len(path)] == nil {
			return nil, errors.New("mixed proof path verification failed")
		}
		leaf := verified[len(path)]
		if _, ok := leaf.PublicKey.(*composite.PublicKey); ok || leaf.PublicKey == nil {
			return nil, errors.New("unsupported proof subject")
		}
		return leaf, nil
	}
	route, err := composite.ClassifyPathEvidence(root, path, nil, options)
	if err != nil {
		return nil, err
	}
	switch route {
	case composite.PathRouteSLH:
		var verified []*composite.VerifiedPathCertificate
		if use == slhProofRenewal {
			verified, err = composite.VerifySLHChainForRenewalWithoutRevocation(
				root, path, options)
		} else {
			verified, err = composite.VerifySLHChainWithoutRevocation(
				root, path, options)
		}
		if err != nil || len(verified) != len(path)+1 ||
			verified[len(verified)-1] == nil {
			return nil, errors.New("SLH proof path verification failed")
		}
		return verified[len(verified)-1].StepCAMetadata()
	case composite.PathRouteClassic:
		anchor, err := x509.ParseCertificate(root)
		if err != nil || anchor.PublicKey == nil {
			return nil, errors.New("SLH proof classical anchor is invalid")
		}
		leaf, err := x509.ParseCertificate(path[len(path)-1])
		if err != nil || leaf.PublicKey == nil {
			return nil, errors.New("SLH proof classical leaf is invalid")
		}
		roots := x509.NewCertPool()
		roots.AddCert(anchor)
		intermediates := x509.NewCertPool()
		for _, encoded := range path[:len(path)-1] {
			issuer, err := x509.ParseCertificate(encoded)
			if err != nil || issuer.PublicKey == nil {
				return nil, errors.New("SLH proof classical issuer is invalid")
			}
			intermediates.AddCert(issuer)
		}
		verified, err := leaf.Verify(x509.VerifyOptions{
			Roots: roots, Intermediates: intermediates,
			CurrentTime: options.Time,
			KeyUsages:   []x509.ExtKeyUsage{options.Purpose},
		})
		if err != nil {
			return nil, err
		}
		for _, chain := range verified {
			if len(chain) != len(path)+1 ||
				!bytes.Equal(chain[len(chain)-1].Raw, root) {
				continue
			}
			matches := true
			for index, certificate := range path {
				if !bytes.Equal(certificate, chain[len(path)-1-index].Raw) {
					matches = false
					break
				}
			}
			if matches {
				return leaf, nil
			}
		}
		return nil, errors.New("SLH proof classical path differs from stored DER")
	default:
		return nil, errors.New("SLH proof path family is unsupported")
	}
}

func slhProofV1BoundedPath(leaf []byte, issuers [][]byte, root []byte,
	policy config.SLHProofPolicy,
) ([][]byte, error) {
	if len(root) == 0 || len(leaf) == 0 {
		return nil, errors.New("SLH proof certificate path is incomplete")
	}
	count := len(issuers)
	if count > 0 && bytes.Equal(issuers[count-1], root) {
		count--
	}
	if count+1 > policy.MaxCertificates {
		return nil, errors.New("SLH proof certificate path is too long")
	}
	total := int64(len(leaf))
	if total > policy.CertificateDERBytes || total > policy.ChainDERBytes {
		return nil, errors.New("SLH proof certificate leaf exceeds its limit")
	}
	path := make([][]byte, 0, count+1)
	for index := count - 1; index >= 0; index-- {
		issuer := issuers[index]
		if len(issuer) == 0 || int64(len(issuer)) > policy.CertificateDERBytes ||
			int64(len(issuer)) > policy.ChainDERBytes-total {
			return nil, errors.New("SLH proof certificate issuer exceeds its limit")
		}
		total += int64(len(issuer))
		path = append(path, issuer)
	}
	path = append(path, leaf)
	return path, nil
}
