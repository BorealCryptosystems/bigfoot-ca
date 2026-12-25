// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"bytes"
	"context"
	"encoding/json"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/smallstep/linkedca"
	"google.golang.org/protobuf/proto"
)

// authorizeEnrollmentChange runs under adminMutex. Granting a key rotation
// never grants a policy edit, a name change or a different issuing path.
// Compare the complete persisted object, including unknown protobuf fields.
func (a *Authority) authorizeEnrollmentChange(ctx context.Context, next *linkedca.Provisioner) error {
	denied := admin.NewError(admin.ErrorUnauthorizedType, "enrollment change not authorized")
	g, err := a.IssuerAdministration().principal(ctx, true)
	if err != nil || g.TargetProvisioner == "" || g.TargetProvisioner != next.GetId() || g.AdminAuthority != next.GetAuthorityId() {
		return denied
	}
	old, err := a.adminDB.GetProvisioner(ctx, next.Id)
	if err != nil {
		return err
	}
	if admin.ProfileRevision(old) != admin.ProfileRevision(next) {
		return admin.NewError(admin.ErrorConflictType, "provisioner revision changed")
	}
	unsupported := admin.NewError(admin.ErrorConflictType, "issuer_revision_required")
	unsupported.Conflict = &admin.PolicyDiagnostic{Operation: "update", Field: "provisioner", Reason: "issuer_revision_required"}
	allowed := proto.Clone(old).(*linkedca.Provisioner)
	switch next.Type {
	case linkedca.Provisioner_JWK:
		before, after := allowed.GetDetails().GetJWK(), next.GetDetails().GetJWK()
		if !g.RotateJWK || before == nil || after == nil {
			return denied
		}
		// Managed rotation only imports a public signing key. Never associate
		// the previous encrypted private key with the replacement public key.
		var key jose.JSONWebKey
		if len(after.EncryptedPrivateKey) != 0 || json.Unmarshal(after.PublicKey, &key) != nil || !key.Valid() || !key.IsPublic() || key.Use != "sig" || !adminLabel(key.KeyID) || jose.ValidateJWK(&key) != nil {
			return admin.NewError(admin.ErrorBadRequestType, "invalid public enrollment key")
		}
		canonical, err := json.Marshal(&key)
		if err != nil || !bytes.Equal(canonical, after.PublicKey) {
			return admin.NewError(admin.ErrorBadRequestType, "expected canonical public JWK")
		}
		before.PublicKey = canonical
		before.EncryptedPrivateKey = nil
	case linkedca.Provisioner_ACME:
		before, after := allowed.GetDetails().GetACME(), next.GetDetails().GetACME()
		if !g.UpdateACMEReplacement || before == nil || after == nil {
			return denied
		}
		if before.ReplacementIdentifierPolicy == after.ReplacementIdentifierPolicy {
			return unsupported
		}
		before.ReplacementIdentifierPolicy = after.ReplacementIdentifierPolicy
	default:
		return denied
	}
	if !proto.Equal(allowed, next) {
		return unsupported
	}
	return nil
}

func (a *Authority) reserveJWKChange(ctx context.Context, p provisioner.Interface) error {
	jwk, ok := p.(*provisioner.JWK)
	snap := a.issuerRuntime.snapshot()
	if !ok || jwk == nil || jwk.Key == nil || snap == nil {
		return ErrRevisionRequired
	}
	key, err := enrollmentKey(jwk)
	if err != nil {
		return admin.NewError(admin.ErrorBadRequestType, "invalid public enrollment key")
	}
	x := snap.lists
	if err = x.guard.ReserveEnrollmentKey(ctx, x.store, snap.revision, key); err != nil {
		return admin.NewError(admin.ErrorConflictType, "cannot reserve enrollment key under current revision")
	}
	return nil
}
