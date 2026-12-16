// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/smallstep/linkedca"
	"github.com/smallstep/nosql/database"
)

func (a *Authority) verifySLHProofV1Admin(ctx context.Context,
	input SLHProofV1RenewRequest,
) (verifiedSLHProofV1Admin, error) {
	invalid := errs.Unauthorized("invalid SLH administrative proof")
	if a == nil || a.config == nil || a.adminDB == nil ||
		!a.IsAdminAPIEnabled() ||
		a.slhProofReplay == nil || ctx == nil || ctx.Err() != nil ||
		len(input.Request) == 0 {
		return verifiedSLHProofV1Admin{}, invalid
	}
	policy := a.config.EffectiveSLHProofPolicy()
	if int64(len(input.Proof)) > policy.JWSBytes ||
		int64(len(input.PresentedLeafDER)) > policy.CertificateDERBytes ||
		len(input.IntermediatesDER)+1 > policy.MaxCertificates {
		return verifiedSLHProofV1Admin{}, errs.BadRequest(
			"SLH administrative proof exceeds its limits")
	}
	release, err := a.acquireSLHProofValidation(ctx)
	if err != nil {
		return verifiedSLHProofV1Admin{}, err
	}
	defer release()
	header, err := jose.ParseSLHProofV1Header(input.Proof,
		policy.JWSBytes, policy.HeaderBytes)
	if err != nil {
		return verifiedSLHProofV1Admin{}, invalid
	}
	var record *db.SLHProofCertificateRecord
	leafDER := input.PresentedLeafDER
	if len(leafDER) == 0 {
		if len(input.IntermediatesDER) != 0 {
			return verifiedSLHProofV1Admin{}, errs.BadRequest(
				"SLH administrative intermediates require a certificate")
		}
		resolver, ok := a.db.(interface {
			GetSLHProofCertificateContext(context.Context, [sha256.Size]byte,
				int64) (*db.SLHProofCertificateRecord, error)
		})
		if !ok {
			return verifiedSLHProofV1Admin{}, errs.InternalServer(
				"SLH administrative certificate store is unavailable")
		}
		record, err = resolver.GetSLHProofCertificateContext(ctx,
			header.Thumbprint, policy.ResolutionBytes)
		if database.IsErrNotFound(err) {
			return verifiedSLHProofV1Admin{}, errs.Unauthorized(
				"SLH administrative certificate thumbprint is unknown")
		}
		if err != nil || record == nil {
			return verifiedSLHProofV1Admin{}, errs.InternalServer(
				"SLH administrative certificate store is unavailable")
		}
		leafDER = record.LeafDER
	}
	thumb := sha256.Sum256(leafDER)
	if !bytes.Equal(thumb[:], header.Thumbprint[:]) {
		return verifiedSLHProofV1Admin{}, invalid
	}
	public, err := slhProofV1LeafPublicKey(leafDER, policy)
	if err != nil {
		return verifiedSLHProofV1Admin{}, invalid
	}
	payload, err := jose.VerifySLHProofV1(input.Proof, leafDER, public,
		policy.JWSBytes, policy.HeaderBytes)
	if err != nil {
		return verifiedSLHProofV1Admin{}, invalid
	}
	claims, err := jose.ParseSLHProofV1Claims(payload)
	if err != nil {
		return verifiedSLHProofV1Admin{}, invalid
	}
	indexed := record != nil
	if record == nil {
		record = &db.SLHProofCertificateRecord{
			LeafDER: leafDER,
			Chains: []db.SLHProofIssuerChain{{
				Origin:        db.SLHProofLocalCertificate,
				ProvisionerID: claims.Issuer,
				IssuerDER:     input.IntermediatesDER,
			}},
		}
	}
	leaf, provisionerID, err := a.validateSLHAdminCertificate(record,
		policy)
	if err != nil || leaf == nil || provisionerID != claims.Issuer {
		return verifiedSLHProofV1Admin{}, invalid
	}
	subject, err := jose.SLHProofV1Subject(leafDER)
	if err != nil || claims.CheckIdentityAndTime(provisionerID, subject,
		a.config.AuthorityConfig.AuthorityID, time.Now().UTC(),
		policy.Lifetime, policy.ClockSkew) != nil {
		return verifiedSLHProofV1Admin{}, invalid
	}
	provider, err := a.loadSLHAdminProvisioner(leaf, provisionerID, indexed)
	if err != nil || provider == nil || provider.GetID() != provisionerID {
		return verifiedSLHProofV1Admin{}, invalid
	}
	var adm *linkedca.Admin
	for _, name := range append(append([]string{leaf.Subject.CommonName},
		leaf.DNSNames...), leaf.EmailAddresses...) {
		if candidate, found := a.LoadAdminBySubProv(name,
			provider.GetName()); found && candidate != nil &&
			candidate.GetProvisionerId() == provisionerID {
			current, err := a.adminDB.GetAdmin(ctx, candidate.GetId())
			if err == nil && current != nil &&
				current.GetProvisionerId() == provisionerID &&
				current.GetSubject() == candidate.GetSubject() {
				adm = current
				break
			}
		}
	}
	if adm == nil {
		return verifiedSLHProofV1Admin{}, invalid
	}
	return verifiedSLHProofV1Admin{
		leaf: leaf, leafDER: leafDER, issuerDER: input.IntermediatesDER,
		admin: adm, claims: claims,
		firstPresent: len(input.PresentedLeafDER) != 0,
	}, nil
}

func (a *Authority) loadSLHAdminProvisioner(leaf *x509.Certificate,
	provisionerID string, indexed bool,
) (provisioner.Interface, error) {
	if a == nil || leaf == nil || provisionerID == "" {
		return nil, errs.Unauthorized("SLH administrative provisioner is invalid")
	}
	if embedded, err := a.unsafeLoadProvisionerFromExtension(leaf); err == nil {
		if embedded.GetID() != provisionerID {
			return nil, errs.Unauthorized("SLH administrative provisioner is invalid")
		}
		return embedded, nil
	}
	if !indexed {
		// The legacy serial index alone cannot establish identity if two
		// issuers used the same serial. Bind its DER before using provenance.
		stored, err := a.db.GetCertificate(leaf.SerialNumber.String())
		if err != nil || stored == nil || !bytes.Equal(stored.Raw, leaf.Raw) {
			return nil, errs.Unauthorized("SLH administrative provisioner is invalid")
		}
	}
	return a.LoadProvisionerByID(provisionerID)
}

func (a *Authority) validateSLHAdminCertificate(
	record *db.SLHProofCertificateRecord,
	policy config.SLHProofPolicy,
) (*x509.Certificate, string, error) {
	anchors := slhProofV1Anchors{}
	for _, root := range a.rootX509Certs {
		if root != nil {
			anchors.local = append(anchors.local, root.Raw)
		}
	}
	verified, err := validateSLHProofV1StoredPath(record, anchors,
		policy, composite.ChainOptions{
			DERLimits:       issuerDERLimits,
			MaxCertificates: policy.MaxCertificates + 1,
			MaxCRLs:         1, MaxPolicyWork: 10000, MaxNameWork: 10000,
			Purpose: x509.ExtKeyUsageClientAuth,
			Time:    time.Now().UTC(),
		})
	if err != nil || verified.leaf == nil ||
		verified.origin != db.SLHProofLocalCertificate ||
		verified.leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return nil, "", errs.Unauthorized("SLH administrative certificate is invalid")
	}
	revoked, err := a.IsRevoked(verified.leaf.SerialNumber.String())
	if err != nil || revoked {
		return nil, "", errs.Unauthorized("SLH administrative certificate is revoked")
	}
	return verified.leaf, verified.provisionerID, nil
}

func (a *Authority) reserveSLHProofV1Admin(ctx context.Context,
	input SLHProofV1RenewRequest, verified verifiedSLHProofV1Admin,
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
		return errs.InternalServer("SLH administrative replay store is unavailable")
	}
	if !reserved {
		return errs.Unauthorized("SLH administrative proof was already used")
	}
	if !verified.firstPresent {
		return nil
	}
	store, ok := a.db.(interface {
		StorePresentedLocalSLHProofCertificate(string, []byte, [][]byte,
			int64, int64, int) error
	})
	if !ok || store.StorePresentedLocalSLHProofCertificate(
		verified.admin.GetProvisionerId(), verified.leafDER,
		verified.issuerDER, policy.CertificateDERBytes,
		policy.ChainDERBytes, policy.MaxCertificates) != nil {
		return errs.InternalServer("SLH administrative certificate store is unavailable")
	}
	return nil
}
