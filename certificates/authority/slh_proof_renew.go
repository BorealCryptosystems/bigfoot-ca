// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/smallstep/nosql/database"
)

// SLHProofV1RenewRequest carries the exact bounded request bytes and public
// certificate path from a renew or rekey HTTP envelope. Request is an empty
// object for renew or contains one signed CSR PEM for rekey. The caller retains
// ownership of all slices. Proof is a bearer secret and must never be logged.
// An absent PresentedLeafDER selects fingerprint resolution by the store.
type SLHProofV1RenewRequest struct {
	Proof            string
	PresentedLeafDER []byte
	IntermediatesDER [][]byte
	Request          json.RawMessage
}

type authorizedSLHProofV1 struct {
	certificate casapi.X509Certificate
	issuerDER   []byte
}

// RenewSLHWithProofV1 resolves a presented or indexed old certificate,
// revalidates its current trust path, signed route claims, provisioner policy
// and atomic replay state before issuing a replacement.
func (a *Authority) RenewSLHWithProofV1(ctx context.Context,
	input SLHProofV1RenewRequest,
) ([]casapi.X509Certificate, error) {
	if a.UsesIssuerRuntime() {
		return nil, ErrRevisionRequired
	}
	if a.mtcRole {
		return nil, errs.Forbidden("classical renewal is unavailable in an MTC authority")
	}
	authorized, err := a.authorizeSLHProofV1(ctx, input, "renew", "x509.renew")
	if err != nil {
		return nil, err
	}
	chain, issuedBy, err := a.renewProofSubject(ctx, authorized, nil)
	var projected []*x509.Certificate
	if err == nil {
		projected, err = projectSLHChain(chain)
	}
	a.meter.X509Renewed(projected, issuedBy, err)
	return chain, err
}

func (a *Authority) authorizeSLHProofV1(ctx context.Context,
	input SLHProofV1RenewRequest, operation, route string,
) (authorizedSLHProofV1, error) {
	if a == nil || a.config == nil || a.slhProofReplay == nil ||
		len(input.Request) == 0 {
		return authorizedSLHProofV1{}, errs.Unauthorized("SLH proof cycle is unavailable")
	}
	policy := a.config.EffectiveSLHProofPolicy()
	if int64(len(input.Proof)) > policy.JWSBytes ||
		int64(len(input.PresentedLeafDER)) > policy.CertificateDERBytes ||
		len(input.IntermediatesDER)+1 > policy.MaxCertificates {
		return authorizedSLHProofV1{}, errs.BadRequest("SLH proof renewal exceeds its limits")
	}
	var request map[string]json.RawMessage
	if err := json.Unmarshal(input.Request, &request); err != nil ||
		request == nil || operation == "renew" && len(request) != 0 ||
		operation == "rekey" && len(request) != 1 {
		return authorizedSLHProofV1{}, errs.BadRequest("SLH cycle request is invalid")
	}
	release, err := a.acquireSLHProofValidation(ctx)
	if err != nil {
		return authorizedSLHProofV1{}, err
	}
	defer release()
	header, err := jose.ParseSLHProofV1Header(input.Proof,
		policy.JWSBytes, policy.HeaderBytes)
	if err != nil {
		return authorizedSLHProofV1{}, errs.Unauthorized("invalid SLH renewal proof")
	}
	var record *db.SLHProofCertificateRecord
	leafDER := input.PresentedLeafDER
	if len(leafDER) == 0 {
		if len(input.IntermediatesDER) != 0 {
			return authorizedSLHProofV1{}, errs.BadRequest("SLH renewal intermediates require a certificate")
		}
		resolver, ok := a.db.(interface {
			GetSLHProofCertificateContext(context.Context, [sha256.Size]byte,
				int64) (*db.SLHProofCertificateRecord, error)
		})
		if !ok {
			return authorizedSLHProofV1{}, errs.InternalServer("SLH renewal certificate store is unavailable")
		}
		var err error
		record, err = resolver.GetSLHProofCertificateContext(ctx,
			header.Thumbprint, policy.ResolutionBytes)
		if database.IsErrNotFound(err) {
			return authorizedSLHProofV1{}, errs.Unauthorized("SLH renewal certificate thumbprint is unknown")
		}
		if err != nil || record == nil {
			return authorizedSLHProofV1{}, errs.InternalServer("SLH renewal certificate store is unavailable")
		}
		leafDER = record.LeafDER
	} else {
		path := db.SLHProofIssuerChain{
			Origin:    db.SLHProofLocalCertificate,
			IssuerDER: input.IntermediatesDER,
		}
		record = &db.SLHProofCertificateRecord{
			LeafDER: leafDER,
			Chains:  []db.SLHProofIssuerChain{path},
		}
	}
	thumb := sha256.Sum256(leafDER)
	if !bytes.Equal(header.Thumbprint[:], thumb[:]) {
		return authorizedSLHProofV1{}, errs.Unauthorized("SLH renewal certificate does not match proof")
	}
	name, selected := a.slhCycleIssuerProfile()
	_, mixedIssuer := a.CompositeX509Profile()
	if mixedIssuer != composite.HasRFC10073CertificateSignature(leafDER) || !selected && !mixedIssuer {
		return authorizedSLHProofV1{}, errs.BadRequest("SLH renewal issuer is unavailable")
	}
	roots := make([][]byte, 0, len(a.rootX509Certs))
	for _, root := range a.rootX509Certs {
		if root != nil && len(root.Raw) != 0 {
			roots = append(roots, root.Raw)
		}
	}
	// For an expired old leaf, validate at its last valid instant while the
	// current trust anchors and provisioner policy still govern renewal.
	now := time.Now().UTC()
	verificationTime := now
	var renewalLeaf *x509.Certificate
	if parsed, parseErr := x509.ParseCertificate(leafDER); parseErr == nil {
		renewalLeaf = parsed
		if parsed.NotAfter.Before(now) {
			verificationTime = parsed.NotAfter.Add(-time.Nanosecond)
		}
	}
	verified, err := validateSLHRenewalStoredPath(record,
		slhProofV1Anchors{local: roots}, policy,
		composite.ChainOptions{
			DERLimits:       issuerDERLimits,
			MaxCertificates: policy.MaxCertificates + 1,
			MaxCRLs:         1, MaxPolicyWork: 10000, MaxNameWork: 10000,
			Time: verificationTime,
		}, renewalLeaf)
	if err != nil || verified.leaf == nil {
		return authorizedSLHProofV1{}, errs.Unauthorized("invalid SLH renewal certificate chain")
	}
	var old casapi.X509Certificate
	if mixedIssuer {
		old, err = casapi.ParseMixedCertificate(leafDER, issuerDERLimits)
	} else {
		old, err = casapi.ParseSLHCertificate(leafDER, issuerDERLimits)
	}
	if err != nil {
		return authorizedSLHProofV1{}, errs.Unauthorized("invalid proof certificate")
	}
	public, err := slhProofV1LeafPublicKey(leafDER, policy)
	if err != nil {
		return authorizedSLHProofV1{}, errs.Unauthorized("invalid renewal subject key")
	}
	payload, err := jose.VerifySLHProofV1(input.Proof, leafDER,
		public, policy.JWSBytes, policy.HeaderBytes)
	if err != nil {
		return authorizedSLHProofV1{}, errs.Unauthorized("invalid SLH renewal signature")
	}
	claims, err := jose.ParseSLHProofV1Claims(payload)
	if err != nil || claims.CheckRequest(input.Request, operation, http.MethodPost,
		route, map[string]string{}) != nil {
		return authorizedSLHProofV1{}, errs.Unauthorized("invalid SLH renewal claims")
	}
	prov, err := a.authorizeRenew(ctx, verified.leaf)
	if err != nil {
		return authorizedSLHProofV1{}, err
	}
	if err := validateRenewalProvisionerProfile(name, prov); err != nil {
		return authorizedSLHProofV1{}, err
	}
	if !mixedIssuer && !a.activeSLHHolder(name, prov) {
		return authorizedSLHProofV1{}, errs.Forbidden("SLH renewal requires a current holder provisioner")
	}
	subject, err := jose.SLHProofV1Subject(leafDER)
	if err != nil || claims.CheckIdentityAndTime(prov.GetID(), subject,
		a.config.AuthorityConfig.AuthorityID, now, policy.Lifetime,
		policy.ClockSkew) != nil {
		return authorizedSLHProofV1{}, errs.Unauthorized("invalid SLH renewal identity")
	}
	reserved, err := a.slhProofReplay.ReserveSLHProof(
		a.config.AuthorityConfig.AuthorityID, subject, claims.ID, input.Proof,
		time.Unix(claims.Expiry, 0).Add(policy.ClockSkew))
	if err != nil {
		return authorizedSLHProofV1{}, errs.InternalServer("SLH renewal replay store is unavailable")
	}
	if !reserved {
		return authorizedSLHProofV1{}, errs.Unauthorized("SLH renewal proof was already used")
	}
	if len(input.PresentedLeafDER) != 0 {
		presenter, ok := a.db.(interface {
			StorePresentedLocalSLHProofCertificate(string, []byte, [][]byte,
				int64, int64, int) error
		})
		if !ok || presenter.StorePresentedLocalSLHProofCertificate(
			prov.GetID(), leafDER, input.IntermediatesDER,
			policy.CertificateDERBytes, policy.ChainDERBytes,
			policy.MaxCertificates) != nil {
			return authorizedSLHProofV1{}, errs.InternalServer("SLH renewal certificate store is unavailable")
		}
	}
	return authorizedSLHProofV1{
		certificate: old,
		issuerDER:   verified.issuerDER,
	}, nil
}

// A mixed leaf uses its own JWS algorithm, never the issuer's composite
// private keys. Selection occurs only after path, proof and replay checks.
func (a *Authority) renewProofSubject(ctx context.Context, verified authorizedSLHProofV1,
	replacement *casapi.X509Request) ([]casapi.X509Certificate, provisioner.Interface, error) {
	if composite.HasRFC10073CertificateSignature(verified.certificate.RawDER()) {
		return a.renewMixedSignature(ctx, verified.certificate, replacement)
	}
	return a.renewSLH(ctx, verified.certificate, replacement, verified.issuerDER)
}
