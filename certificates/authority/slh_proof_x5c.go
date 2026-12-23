// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"net/http"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/smallstep/nosql/database"
)

type verifiedSLHProofV1X5C struct {
	leaf         *x509.Certificate
	leafDER      []byte
	issuerDER    [][]byte
	provisioner  *provisioner.X5C
	claims       jose.SLHProofV1Claims
	firstPresent bool
}

func (a *Authority) verifySLHProofV1X5C(ctx context.Context,
	input SLHProofV1RenewRequest, operation, route string,
) (verifiedSLHProofV1X5C, error) {
	invalid := errs.Unauthorized("invalid X5C proof v1")
	if a == nil || a.config == nil || a.slhProofReplay == nil ||
		ctx == nil || len(input.Request) == 0 {
		return verifiedSLHProofV1X5C{}, invalid
	}
	policy := a.config.EffectiveSLHProofPolicy()
	if int64(len(input.Proof)) > policy.JWSBytes ||
		int64(len(input.PresentedLeafDER)) > policy.CertificateDERBytes ||
		len(input.IntermediatesDER)+1 > policy.MaxCertificates {
		return verifiedSLHProofV1X5C{}, errs.BadRequest("X5C proof exceeds its limits")
	}
	release, err := a.acquireSLHProofValidation(ctx)
	if err != nil {
		return verifiedSLHProofV1X5C{}, err
	}
	defer release()
	header, err := jose.ParseSLHProofV1Header(input.Proof,
		policy.JWSBytes, policy.HeaderBytes)
	if err != nil {
		return verifiedSLHProofV1X5C{}, invalid
	}
	var record *db.SLHProofCertificateRecord
	leafDER := input.PresentedLeafDER
	if len(leafDER) == 0 {
		if len(input.IntermediatesDER) != 0 {
			return verifiedSLHProofV1X5C{}, errs.BadRequest(
				"X5C intermediates require a presented certificate")
		}
		resolver, ok := a.db.(interface {
			GetSLHProofCertificateContext(context.Context, [sha256.Size]byte,
				int64) (*db.SLHProofCertificateRecord, error)
		})
		if !ok {
			return verifiedSLHProofV1X5C{}, errs.InternalServer(
				"X5C certificate store is unavailable")
		}
		record, err = resolver.GetSLHProofCertificateContext(ctx,
			header.Thumbprint, policy.ResolutionBytes)
		if database.IsErrNotFound(err) {
			return verifiedSLHProofV1X5C{}, errs.Unauthorized(
				"X5C certificate thumbprint is unknown")
		}
		if err != nil || record == nil {
			return verifiedSLHProofV1X5C{}, errs.InternalServer(
				"X5C certificate store is unavailable")
		}
		leafDER = record.LeafDER
	}
	thumb := sha256.Sum256(leafDER)
	if !bytes.Equal(thumb[:], header.Thumbprint[:]) {
		return verifiedSLHProofV1X5C{}, invalid
	}
	public, err := slhProofV1LeafPublicKey(leafDER, policy)
	if err != nil {
		return verifiedSLHProofV1X5C{}, invalid
	}
	payload, err := jose.VerifySLHProofV1(input.Proof, leafDER, public,
		policy.JWSBytes, policy.HeaderBytes)
	if err != nil {
		return verifiedSLHProofV1X5C{}, invalid
	}
	claims, err := jose.ParseSLHProofV1Claims(payload)
	if err != nil || claims.CheckRequest(input.Request, operation,
		http.MethodPost, route, map[string]string{}) != nil {
		return verifiedSLHProofV1X5C{}, invalid
	}
	identity, err := a.LoadProvisionerByID(claims.Issuer)
	provider, ok := identity.(*provisioner.X5C)
	if err != nil || !ok || provider == nil || provider.GetID() != claims.Issuer {
		return verifiedSLHProofV1X5C{}, invalid
	}
	if record == nil {
		record = &db.SLHProofCertificateRecord{
			LeafDER: leafDER,
			Chains: []db.SLHProofIssuerChain{{
				Origin:        db.SLHProofExternalCertificate,
				ProvisionerID: provider.GetID(),
				IssuerDER:     input.IntermediatesDER,
			}},
		}
	}
	anchors := slhProofV1Anchors{external: make(map[string][][]byte)}
	for _, path := range record.Chains {
		if path.Origin != db.SLHProofExternalCertificate ||
			path.ProvisionerID == "" {
			continue
		}
		if _, seen := anchors.external[path.ProvisionerID]; seen {
			continue
		}
		candidate, err := a.LoadProvisionerByID(path.ProvisionerID)
		if err != nil {
			continue
		}
		if x5c, ok := candidate.(*provisioner.X5C); ok && x5c != nil {
			anchors.external[path.ProvisionerID] = x5c.ProofRootsDER()
		}
	}
	verified, err := validateSLHProofV1StoredPath(record, anchors, policy,
		composite.ChainOptions{
			DERLimits:       issuerDERLimits,
			MaxCertificates: policy.MaxCertificates + 1,
			MaxCRLs:         1, MaxPolicyWork: 10000, MaxNameWork: 10000,
			Purpose: x509.ExtKeyUsageClientAuth,
			Time:    time.Now().UTC(),
		})
	if err != nil || verified.leaf == nil ||
		verified.origin != db.SLHProofExternalCertificate ||
		verified.provisionerID != provider.GetID() ||
		verified.leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return verifiedSLHProofV1X5C{}, invalid
	}
	now := time.Now().UTC()
	subject, err := jose.SLHProofV1Subject(leafDER)
	if err != nil || claims.CheckIdentityAndTime(provider.GetID(), subject,
		a.config.AuthorityConfig.AuthorityID, now, policy.Lifetime,
		policy.ClockSkew) != nil {
		return verifiedSLHProofV1X5C{}, invalid
	}
	return verifiedSLHProofV1X5C{
		leaf: verified.leaf, leafDER: leafDER,
		issuerDER: input.IntermediatesDER, provisioner: provider,
		claims: claims, firstPresent: len(input.PresentedLeafDER) != 0,
	}, nil
}

func slhProofV1LeafPublicKey(leafDER []byte,
	policy config.SLHProofPolicy,
) (crypto.PublicKey, error) {
	limits := issuerDERLimits
	if policy.CertificateDERBytes < int64(limits.MaxBytes) {
		limits.MaxBytes = int(policy.CertificateDERBytes)
	}
	if composite.HasRFC10073CertificateSignature(leafDER) {
		leaf, err := composite.ParseMixedCertificate(leafDER, limits)
		if err != nil || leaf.PublicKey == nil {
			return nil, errors.New("mixed proof leaf key is unavailable")
		}
		if _, compositeKey := leaf.PublicKey.(*composite.PublicKey); compositeKey {
			return nil, errors.New("unsupported proof subject")
		}
		return leaf.PublicKey, nil
	}
	if leaf, err := composite.ParseSLHCertificate(leafDER, limits); err == nil {
		return leaf.SubjectPublicKey()
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil || leaf.PublicKey == nil {
		return nil, errors.New("X5C proof leaf key is unavailable")
	}
	return leaf.PublicKey, nil
}

func (a *Authority) reserveSLHProofV1X5C(ctx context.Context,
	input SLHProofV1RenewRequest, verified verifiedSLHProofV1X5C,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	policy := a.config.EffectiveSLHProofPolicy()
	reserved, err := a.slhProofReplay.ReserveSLHProof(
		a.config.AuthorityConfig.AuthorityID,
		verified.claims.Subject, verified.claims.ID, input.Proof,
		time.Unix(verified.claims.Expiry, 0).Add(policy.ClockSkew))
	if err != nil {
		return errs.InternalServer("X5C proof replay store is unavailable")
	}
	if !reserved {
		return errs.Unauthorized("X5C proof was already used")
	}
	if !verified.firstPresent {
		return nil
	}
	store, ok := a.db.(interface {
		StorePresentedSLHProofCertificate(string, []byte, [][]byte,
			int64, int64, int) error
	})
	if !ok || store.StorePresentedSLHProofCertificate(
		verified.provisioner.GetID(), verified.leafDER, verified.issuerDER,
		policy.CertificateDERBytes, policy.ChainDERBytes,
		policy.MaxCertificates) != nil {
		return errs.InternalServer("X5C certificate store is unavailable")
	}
	return nil
}
