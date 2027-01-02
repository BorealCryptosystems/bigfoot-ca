// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/google/uuid"
)

// Check the actual historical version even if the current version of the
// same generation changed. Never build this path from service TLS roots.
// The live guard separately enforces status, grace and current authority.
func (a *Authority) holderPath(fingerprint registry.Digest, presented []byte, parents [][]byte, now time.Time, maxBytes int64) (*x509.Certificate, provisioner.Interface, error) {
	snap := a.issuerRuntime.snapshot()
	old, prior, err := a.registeredHolderPath(snap, fingerprint, presented, parents, now, maxBytes)
	if err != nil {
		return nil, nil, err
	}
	_, prov, err := a.successorProvisioner(snap, prior)
	if err != nil {
		return nil, nil, registry.ErrInvalid
	}
	return old, prov, nil
}

// Resolve the exact historical chain without granting current issuance rights.
func (a *Authority) registeredHolderPath(snap *issuerSnapshot, fingerprint registry.Digest, presented []byte, parents [][]byte, now time.Time, maxBytes int64) (*x509.Certificate, registry.Reservation, error) {
	invalid := registry.ErrInvalid
	if snap == nil {
		return nil, registry.Reservation{}, invalid
	}
	store := snap.lists.store
	prior, raw, err := store.ByFingerprint(fingerprint)
	if err != nil || prior.Request.Protocol != registry.Native || len(presented) > 0 && !bytes.Equal(raw, presented) {
		return nil, registry.Reservation{}, invalid
	}
	ref, err := store.LoadPath(prior.Request.Path)
	if err != nil || len(ref.DER) == 0 || len(parents) > len(ref.DER) {
		return nil, registry.Reservation{}, invalid
	}
	for i, der := range parents {
		if !bytes.Equal(der, ref.DER[len(ref.DER)-1-i]) {
			return nil, registry.Reservation{}, invalid
		}
	}
	size := int64(len(raw))
	for _, der := range ref.DER {
		size += int64(len(der))
	}
	if size > maxBytes {
		return nil, registry.Reservation{}, invalid
	}
	old, err := composite.ParseMixedCertificate(raw, issuerDERLimits)
	if err != nil || old.IsCA || old.KeyUsage&x509.KeyUsageDigitalSignature == 0 || now.Before(old.NotBefore) {
		return nil, registry.Reservation{}, invalid
	}
	if now.After(old.NotAfter) {
		now = old.NotAfter
	}
	options := composite.ChainOptions{
		DERLimits: issuerDERLimits, MaxCertificates: maxCompositeIssuerCertificates + 1, MaxCRLs: 1,
		MaxPolicyWork: 10000, MaxNameWork: 10000, Time: now, Purpose: x509.ExtKeyUsageClientAuth,
	}
	path := append(ref.DER[1:len(ref.DER):len(ref.DER)], raw)
	if _, err = composite.VerifyMixedChainWithoutRevocation(ref.DER[0], path, options); err != nil {
		return nil, registry.Reservation{}, invalid
	}
	return old, prior, nil
}

// RenewRoutedToken requires a signed holder proof. Pair selects the
// composite JWS contract with mandatory operation and rekey CSR binding.
// The compact token is never persisted or returned. Nonzero IDs on error
// require reconciliation just as for RenewRoutedPeer.
func (a *Authority) RenewRoutedToken(ctx context.Context, token string, pair bool, csr []byte) ([]*x509.Certificate, uuid.UUID, error) {
	denied := errs.Unauthorized("invalid holder proof")
	if !a.UsesIssuerRuntime() || a.config == nil || a.db == nil || !pair && csr != nil {
		return nil, uuid.Nil, denied
	}
	release, err := a.acquireSLHProofValidation(ctx)
	if err != nil {
		return nil, uuid.Nil, err
	}
	defer release()
	var claims compositeRenewClaims
	chain, err := jose.VerifyHolderX5C(token, pair, issuerDERLimits, maxCompositeIssuerCertificates+1, a.MaxCompositeLifecycleBytes(), &claims)
	if err != nil {
		return nil, uuid.Nil, denied
	}
	now := time.Now().UTC()
	fingerprint := sha256.Sum256(chain[0])
	old, prov, err := a.holderPath(fingerprint, chain[0], chain[1:], now, composite.MaxTransportChainDERBytes)
	if err != nil || !a.validHolderClaims(claims, old, prov, pair, csr, now) {
		return nil, uuid.Nil, denied
	}
	// The classical client omits jti. Bind reuse to the exact signed
	// input in that case, independently of randomized signature bytes.
	key, err := holderReplayKey(token, claims.ID)
	if err != nil {
		return nil, uuid.Nil, denied
	}
	replay, err := nativeDigest("holder-replay", fingerprint, key)
	if err != nil {
		return nil, uuid.Nil, denied
	}
	consume := func() error { return a.useVerifiedTokenID("consumed", base64.RawURLEncoding.EncodeToString(replay[:])) }
	return a.renewRouted(ctx, old, csr, "x5c", consume)
}

func (a *Authority) validHolderClaims(c compositeRenewClaims, old *x509.Certificate, p provisioner.Interface, pair bool, csr []byte, now time.Time) bool {
	if c.IssuedAt == nil || c.NotBefore == nil || c.Expiry == nil || c.IssuedAt.Time().After(now) ||
		!c.Expiry.Time().After(c.IssuedAt.Time()) || c.Expiry.Time().Sub(c.IssuedAt.Time()) > compositeRenewTokenLifetime ||
		c.Subject != old.Subject.CommonName || c.ValidateWithLeeway(jose.Expected{Time: now}, 0) != nil ||
		c.Issuer != "step-ca-client/1.0" && c.Issuer != p.GetName() || pair && c.ID == "" {
		return false
	}
	renew := matchesAudience(c.Audience, a.config.GetAudiences().Renew)
	rekey := matchesAudience(c.Audience, append(hostAudiences(a.config.Audience("/1.0/rekey")), hostAudiences(a.config.Audience("/rekey"))...))
	if csr == nil {
		return renew && !rekey && c.CSRHash == "" && (c.Operation == "renew" || !pair && c.Operation == "")
	}
	digest := sha256.Sum256(csr)
	return pair && rekey && !renew && c.Operation == "rekey" && c.CSRHash == base64.RawURLEncoding.EncodeToString(digest[:])
}

// RenewRoutedSLH verifies proof v1 against the receipt selected by the
// signed thumbprint. Presented certificates can only narrow that lookup.
// The request is borrowed for this call. Reconcile nonzero IDs on error.
func (a *Authority) RenewRoutedSLH(ctx context.Context, in SLHProofV1RenewRequest, rekey bool) ([]*x509.Certificate, uuid.UUID, error) {
	denied := errs.Unauthorized("invalid holder proof")
	if a == nil || a.config == nil || int64(len(in.Request)) > a.config.EffectiveSLHProofPolicy().ApplicationBytes {
		return nil, uuid.Nil, denied
	}
	op := "renew"
	var csr []byte
	if rekey {
		op = "rekey"
		release, err := a.acquireSLHProofValidation(ctx)
		if err != nil {
			return nil, uuid.Nil, err
		}
		request, err := parseSLHProofV1RekeyRequest(in.Request, a.config.EffectiveSLHProofPolicy())
		release()
		if err != nil {
			return nil, uuid.Nil, denied
		}
		csr = request.RawDER()
	} else {
		var body map[string]json.RawMessage
		if json.Unmarshal(in.Request, &body) != nil || body == nil || len(body) != 0 {
			return nil, uuid.Nil, denied
		}
	}
	old, consume, err := a.verifyRoutedSLHHolder(ctx, in, op)
	if err != nil {
		return nil, uuid.Nil, err
	}
	return a.renewRouted(ctx, old, csr, "slh-v1", consume)
}

// Authenticate a registered holder independently of issuance eligibility.
// The caller must authorize its operation before consuming this proof.
func (a *Authority) verifyRoutedSLHHolder(ctx context.Context, in SLHProofV1RenewRequest, op string) (*x509.Certificate, func() error, error) {
	denied := errs.Unauthorized("invalid holder proof")
	if a == nil || ctx == nil || a.config == nil || !a.UsesIssuerRuntime() || !a.config.SLHProofActive() || a.slhProofReplay == nil {
		return nil, nil, denied
	}
	policy := a.config.EffectiveSLHProofPolicy()
	if int64(len(in.Proof)) > policy.JWSBytes || int64(len(in.Request)) > policy.ApplicationBytes ||
		int64(len(in.PresentedLeafDER)) > policy.CertificateDERBytes || len(in.IntermediatesDER)+1 > policy.MaxCertificates ||
		len(in.PresentedLeafDER) == 0 && len(in.IntermediatesDER) != 0 {
		return nil, nil, denied
	}
	release, err := a.acquireSLHProofValidation(ctx)
	if err != nil {
		return nil, nil, err
	}
	defer release()
	header, err := jose.ParseSLHProofV1Header(in.Proof, policy.JWSBytes, policy.HeaderBytes)
	if err != nil {
		return nil, nil, denied
	}
	now := time.Now().UTC()
	old, prior, err := a.registeredHolderPath(a.issuerRuntime.snapshot(), header.Thumbprint, in.PresentedLeafDER, in.IntermediatesDER, now, policy.ResolutionBytes)
	if err != nil {
		return nil, nil, denied
	}
	key, err := slhProofV1LeafPublicKey(old.Raw, policy)
	if err != nil {
		return nil, nil, denied
	}
	payload, err := jose.VerifySLHProofV1(in.Proof, old.Raw, key, policy.JWSBytes, policy.HeaderBytes)
	if err != nil {
		return nil, nil, denied
	}
	claims, err := jose.ParseSLHProofV1Claims(payload)
	if err != nil {
		return nil, nil, denied
	}
	subject, err := jose.SLHProofV1Subject(old.Raw)
	id := a.config.AuthorityConfig.AuthorityID
	if err != nil || sha256.Sum256([]byte(claims.Issuer)) != prior.Request.Provisioner || claims.CheckRequest(in.Request, op, http.MethodPost, "x509."+op, map[string]string{}) != nil ||
		claims.CheckIdentityAndTime(claims.Issuer, subject, id, now, policy.Lifetime, policy.ClockSkew) != nil {
		return nil, nil, denied
	}
	consume := func() error {
		ok, err := a.slhProofReplay.ReserveSLHProof(id, subject, claims.ID, in.Proof, time.Unix(claims.Expiry, 0).Add(policy.ClockSkew))
		if err != nil || !ok {
			return denied
		}
		return nil
	}
	return old, consume, nil
}

func holderReplayKey(token, jti string) (string, error) {
	header, rest, ok := strings.Cut(token, ".")
	body, _, last := strings.Cut(rest, ".")
	if !ok || !last {
		return "", registry.ErrInvalid
	}
	for _, part := range []string{header, body} {
		raw, err := base64.RawURLEncoding.Strict().DecodeString(part)
		if err != nil {
			return "", registry.ErrInvalid
		}
		obj, err := signedObject(raw)
		if err != nil || obj["issuerGeneration"] != nil || obj["population"] != nil {
			return "", registry.ErrInvalid
		}
	}
	if jti != "" {
		return "id:" + jti, nil
	}
	return "signed:" + header + "." + body, nil
}
