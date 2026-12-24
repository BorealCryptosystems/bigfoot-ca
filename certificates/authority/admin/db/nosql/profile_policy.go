// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"crypto/rand"
	"errors"

	"github.com/smallstep/linkedca"
	"google.golang.org/protobuf/proto"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin"
)

// AuthorityID returns the administration namespace owning provisioner rows.
// This can differ from the UUID binding the CA to its KEM store.
func (db *DB) AuthorityID() string { return db.authorityID }

// KEMRevisionFromRecord validates the administration row read in the PoP
// reservation transaction. It never performs a separate, racy database read.
func KEMRevisionFromRecord(data []byte, authorityID, provisionerID string) (string, error) {
	if authorityID == "" || provisionerID == "" {
		return "", errors.New("missing administration identity")
	}
	db := &DB{authorityID: authorityID}
	p, err := db.unmarshalProvisioner(data, provisionerID)
	if err != nil {
		return "", err
	}
	ac := p.GetDetails().GetACME()
	if p.Id != provisionerID || p.Type != linkedca.Provisioner_ACME || ac.GetKemPolicy() == nil ||
		ac.GetKemEnrollment() == nil || ac.GetDisableKem() || ac.GetKemRevision() == "" {
		return "", errors.New("inactive KEM administration record")
	}
	return ac.GetKemRevision(), nil
}

type profileWriteKey struct{}
type profileWrite struct {
	before *linkedca.Provisioner
	after  *linkedca.Provisioner
}

func advanceProfileRevision(p *linkedca.Provisioner) {
	if ac := p.GetDetails().GetACME(); ac != nil {
		ac.KemRevision = rand.Text()
		ac.DisableKem = false
		ac.DisableSignaturePolicy = false
	} else {
		jwk := p.GetDetails().GetJWK()
		jwk.PolicyRevision = rand.Text()
		jwk.DisableSignaturePolicy = false
	}
}

func (db *DB) createProfileRevision(p *linkedca.Provisioner) error {
	if !admin.HasProfileControls(p) {
		return nil
	}
	ac, jwk := p.GetDetails().GetACME(), p.GetDetails().GetJWK()
	if !db.SupportsScopedPolicies() || admin.ProfileRevision(p) != "" ||
		ac.GetDisableKem() || ac.GetDisableSignaturePolicy() || jwk.GetDisableSignaturePolicy() ||
		(ac != nil && p.Type != linkedca.Provisioner_ACME) || (jwk != nil && p.Type != linkedca.Provisioner_JWK) ||
		(ac.GetKemPolicy() == nil) != (ac.GetKemEnrollment() == nil) {
		return admin.NewError(admin.ErrorBadRequestType, "invalid initial profile controls or unsupported administration store")
	}
	advanceProfileRevision(p)
	return nil
}

// PrepareProfileUpdate runs under the authority writer lock. The private
// context binds the expected row and the exact validated revision to the later
// compare-and-swap, including scoped name-policy and webhook writes.
func (db *DB) PrepareProfileUpdate(ctx context.Context, next *linkedca.Provisioner) (context.Context, error) {
	current, err := db.GetProvisioner(ctx, next.GetId())
	if err != nil {
		return ctx, err
	}
	if !admin.HasProfileControls(current) && !admin.HasProfileControls(next) {
		return ctx, nil
	}
	if !db.SupportsScopedPolicies() {
		return ctx, admin.NewError(admin.ErrorBadRequestType, "profile policies require an exclusive administration store")
	}
	if err := admin.CheckProfileAdmin(ctx); err != nil {
		return ctx, err
	}
	if current.Type != next.Type || current.AuthorityId != next.AuthorityId || admin.ProfileRevision(current) != admin.ProfileRevision(next) {
		return ctx, admin.NewError(admin.ErrorConflictType, "provisioner or profile revision changed")
	}
	oldAC, ac := current.GetDetails().GetACME(), next.GetDetails().GetACME()
	oldJWK, jwk := current.GetDetails().GetJWK(), next.GetDetails().GetJWK()
	prior, updated := oldAC.GetSignaturePolicy(), ac.GetSignaturePolicy()
	if next.Type == linkedca.Provisioner_JWK {
		prior, updated = oldJWK.GetSignaturePolicy(), jwk.GetSignaturePolicy()
	}
	if prior != nil && updated != nil && (prior.AllowedOperations != nil && updated.AllowedOperations == nil ||
		prior.AllowedKeyUsages != nil && updated.AllowedKeyUsages == nil ||
		prior.AllowedExtendedKeyUsages != nil && updated.AllowedExtendedKeyUsages == nil ||
		prior.AllowedRsaBits != nil && updated.AllowedRsaBits == nil ||
		prior.AllowedEcdsaCurves != nil && updated.AllowedEcdsaCurves == nil) {
		return ctx, admin.NewError(admin.ErrorConflictType, "signature restrictions cannot be silently removed")
	}
	switch next.Type {
	case linkedca.Provisioner_ACME:
		if ac == nil || oldAC == nil || oldAC.PublicDnsOnly && !ac.PublicDnsOnly ||
			(ac.KemPolicy == nil) != (ac.KemEnrollment == nil) ||
			ac.DisableKem != (oldAC.KemPolicy != nil && ac.KemPolicy == nil) ||
			ac.DisableSignaturePolicy != (oldAC.SignaturePolicy != nil && ac.SignaturePolicy == nil) {
			return ctx, admin.NewError(admin.ErrorConflictType, "ACME profile controls cannot be silently removed")
		}
	case linkedca.Provisioner_JWK:
		if jwk == nil || oldJWK == nil || jwk.DisableSignaturePolicy != (oldJWK.SignaturePolicy != nil && jwk.SignaturePolicy == nil) {
			return ctx, admin.NewError(admin.ErrorConflictType, "JWK profile controls cannot be silently removed")
		}
	default:
		return ctx, admin.NewError(admin.ErrorBadRequestType, "unsupported provisioner profile controls")
	}
	advanceProfileRevision(next)
	return context.WithValue(ctx, profileWriteKey{}, profileWrite{before: current, after: proto.Clone(next).(*linkedca.Provisioner)}), nil
}

func checkProfileWrite(ctx context.Context, old *dbProvisioner, next *linkedca.Provisioner) error {
	if old.Type != linkedca.Provisioner_ACME && old.Type != linkedca.Provisioner_JWK && !admin.HasProfileControls(next) {
		return nil
	}
	current, err := old.convert2linkedca()
	if err != nil {
		return err
	}
	if !admin.HasProfileControls(current) && !admin.HasProfileControls(next) {
		return nil
	}
	write, ok := ctx.Value(profileWriteKey{}).(profileWrite)
	if !ok || !proto.Equal(write.before, current) || !proto.Equal(write.after, next) {
		return admin.NewError(admin.ErrorConflictType, "profile update not authorized for this revision")
	}
	return nil
}

func (db *DB) checkProfileDelete(ctx context.Context, old *dbProvisioner) error {
	if old.Type != linkedca.Provisioner_ACME && old.Type != linkedca.Provisioner_JWK {
		return nil
	}
	p, err := old.convert2linkedca()
	if err != nil {
		return err
	}
	if admin.HasProfileControls(p) && (!db.SupportsScopedPolicies() || admin.ProfileRevision(p) == "") {
		return admin.NewError(admin.ErrorBadRequestType, "cannot delete unversioned profile controls")
	}
	return admin.CheckProfileDelete(ctx, admin.ProfileRevision(p))
}
