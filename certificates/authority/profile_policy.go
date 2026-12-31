// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"context"
	"slices"

	"github.com/smallstep/linkedca"
	"google.golang.org/protobuf/proto"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin"
	adminNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
)

func signatureToCertificates(p *linkedca.SignaturePolicy) *provisioner.SignaturePolicy {
	if p == nil {
		return nil
	}
	s := &provisioner.SignaturePolicy{
		AllowedProfiles:          slices.Clone(p.AllowedProfiles),
		AllowedOperations:        stringValues(p.AllowedOperations),
		AllowedKeyUsages:         stringValues(p.AllowedKeyUsages),
		AllowedExtendedKeyUsages: stringValues(p.AllowedExtendedKeyUsages),
		AllowedECDSACurves:       stringValues(p.AllowedEcdsaCurves),
	}
	if p.AllowedRsaBits != nil {
		s.AllowedRSABits = append([]uint32{}, p.AllowedRsaBits.Values...)
	}
	return s
}

func signatureToLinkedca(p *provisioner.SignaturePolicy) *linkedca.SignaturePolicy {
	if p == nil {
		return nil
	}
	s := &linkedca.SignaturePolicy{
		AllowedProfiles:          slices.Clone(p.AllowedProfiles),
		AllowedOperations:        restriction(p.AllowedOperations),
		AllowedKeyUsages:         restriction(p.AllowedKeyUsages),
		AllowedExtendedKeyUsages: restriction(p.AllowedExtendedKeyUsages),
		AllowedEcdsaCurves:       restriction(p.AllowedECDSACurves),
	}
	if p.AllowedRSABits != nil {
		s.AllowedRsaBits = &linkedca.BitSizeRestriction{Values: slices.Clone(p.AllowedRSABits)}
	}
	return s
}

func enrollmentToCertificates(p *linkedca.KEMEnrollment) *provisioner.KEMEnrollment {
	if p == nil {
		return nil
	}
	return &provisioner.KEMEnrollment{
		AllowedMethods:            slices.Clone(p.AllowedMethods),
		DefaultMethod:             p.DefaultMethod,
		RequireCryptographicProof: p.RequireCryptographicProof,
	}
}

func enrollmentToLinkedca(p *provisioner.KEMEnrollment) *linkedca.KEMEnrollment {
	if p == nil {
		return nil
	}
	return &linkedca.KEMEnrollment{
		AllowedMethods:            slices.Clone(p.AllowedMethods),
		DefaultMethod:             p.DefaultMethod,
		RequireCryptographicProof: p.RequireCryptographicProof,
	}
}

func kemToCertificates(p *linkedca.KEMPolicy) *provisioner.KEMPolicy {
	if p == nil {
		return nil
	}
	return &provisioner.KEMPolicy{
		AllowedProfiles:         slices.Clone(p.AllowedProfiles),
		RequireCompositeSubject: p.RequireCompositeSubject,
		RequireCompositeIssuer:  p.RequireCompositeIssuer,
		AllowAlgorithmFallback:  p.AllowAlgorithmFallback,
	}
}

func kemToLinkedca(p *provisioner.KEMPolicy) *linkedca.KEMPolicy {
	if p == nil {
		return nil
	}
	return &linkedca.KEMPolicy{
		AllowedProfiles:         slices.Clone(p.AllowedProfiles),
		RequireCompositeSubject: p.RequireCompositeSubject,
		RequireCompositeIssuer:  p.RequireCompositeIssuer,
		AllowAlgorithmFallback:  p.AllowAlgorithmFallback,
	}
}

type profileStore interface {
	SupportsScopedPolicies() bool
	PrepareProfileUpdate(context.Context, *linkedca.Provisioner) (context.Context, error)
}

func (a *Authority) checkProfileStore(ctx context.Context, p *linkedca.Provisioner) error {
	if !admin.HasProfileControls(p) || !a.IsAdminAPIEnabled() {
		return nil
	}
	if err := a.checkProfileBackend(p); err != nil {
		return err
	}
	return admin.CheckProfileAdmin(ctx)
}

func (a *Authority) readsSharedProfiles() bool {
	store, ok := a.adminDB.(*adminNoSQL.DB)
	return ok && store.ReadsSharedProfiles()
}

// A replica may omit bootstrap declarations. If it keeps any explicit
// signature restrictions, never silently replace them with different ones.
func (a *Authority) checkSharedDeclarations(rows []*linkedca.Provisioner) error {
	if !a.readsSharedProfiles() {
		return nil
	}
	byName := make(map[string]*linkedca.Provisioner, len(rows))
	for _, row := range rows {
		byName[row.GetName()] = row
	}
	for _, p := range a.config.AuthorityConfig.Provisioners {
		if policy := provisioner.SubjectPolicy(p); policy != nil {
			row := byName[p.GetName()]
			if row == nil || !proto.Equal(signatureToLinkedca(policy), admin.SignaturePolicy(row)) {
				return admin.NewError(admin.ErrorConflictType, "shared signature profile differs from the configured restriction")
			}
		}
	}
	return nil
}

func (a *Authority) validateStoredProfile(p *linkedca.Provisioner) error {
	if !admin.HasProfileControls(p) {
		return nil
	}
	ac := p.GetDetails().GetACME()
	if admin.ProfileRevision(p) == "" || ac.GetDisableKem() || admin.DisablesSignaturePolicy(p) || !admin.SupportsSignaturePolicy(p) {
		return admin.NewError(admin.ErrorBadRequestType, "invalid stored provisioner profile revision or action")
	}
	// A versioned, immutable base restriction can be applied by every
	// replica. Never use this exception in the mutation path.
	if a.readsSharedProfiles() && admin.SharedSignatureProfile(p) {
		return signatureToCertificates(admin.SignaturePolicy(p)).Validate(false)
	}
	return a.checkProfileBackend(p)
}

func (a *Authority) checkProfileBackend(p *linkedca.Provisioner) error {
	if !admin.HasProfileControls(p) {
		return nil
	}
	store, ok := a.adminDB.(profileStore)
	if !ok || !store.SupportsScopedPolicies() {
		return admin.NewError(admin.ErrorBadRequestType, "profile policies require an exclusive local administration store")
	}
	if ac := p.GetDetails().GetACME(); ac.GetKemEnrollment() != nil || ac.GetKemPolicy() != nil {
		if a.config.ACMEPoP == nil || a.config.ACMEPoP.Validate() != nil {
			return admin.NewError(admin.ErrorBadRequestType, "KEM enrollment requires a configured acmePoP service")
		}
	}
	return nil
}

func cachedProfileRevision(p provisioner.Interface) string {
	// Disabled provisioners retain their administrative revision. Read
	// metadata only, without making them eligible for authentication.
	switch disabled := p.(type) {
	case provisioner.Uninitialized:
		p = disabled.Interface
	case *provisioner.Uninitialized:
		if disabled == nil {
			return ""
		}
		p = disabled.Interface
	}
	_, revision, _ := provisioner.SignedSubjectSettings(p)
	return revision
}

func stringValues(r *linkedca.StringRestriction) []string {
	if r == nil {
		return nil
	}
	return append([]string{}, r.Values...)
}

func restriction(values []string) *linkedca.StringRestriction {
	if values == nil {
		return nil
	}
	return &linkedca.StringRestriction{Values: slices.Clone(values)}
}

// ParseSignaturePolicy accepts the same policy file as the CA. A partial
// update retains existing restrictions. Removing the entire policy is an
// explicit and separately authorized operation.
func ParseSignaturePolicy(data []byte, current *linkedca.SignaturePolicy) (*linkedca.SignaturePolicy, error) {
	value := signatureToCertificates(current)
	if value == nil {
		value = new(provisioner.SignaturePolicy)
	}
	if err := value.UnmarshalJSON(data); err != nil {
		return nil, err
	}
	if err := value.Validate(false); err != nil {
		return nil, err
	}
	return signatureToLinkedca(value), nil
}
