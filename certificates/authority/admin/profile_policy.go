// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package admin

import (
	"context"
	"strconv"

	"github.com/smallstep/linkedca"
)

// ProfileRevision is a public conditional-write token, never an authorization.
func ProfileRevision(p *linkedca.Provisioner) string {
	if ac := p.GetDetails().GetACME(); ac != nil {
		return ac.GetKemRevision()
	}
	return p.GetDetails().GetJWK().GetPolicyRevision()
}

// HasProfileControls includes disabled policies with a retained revision.
// Dropping the revision on disable would make stale unversioned writes valid again.
func HasProfileControls(p *linkedca.Provisioner) bool {
	ac, jwk := p.GetDetails().GetACME(), p.GetDetails().GetJWK()
	return ProfileRevision(p) != "" || ac.GetKemPolicy() != nil || ac.GetKemEnrollment() != nil ||
		ac.GetDisableKem() || ac.GetPublicDnsOnly() || ac.GetSignaturePolicy() != nil || jwk.GetSignaturePolicy() != nil ||
		ac.GetDisableSignaturePolicy() || jwk.GetDisableSignaturePolicy()
}

// CheckProfileAdmin protects writes to the allowed subject and proof profiles.
func CheckProfileAdmin(ctx context.Context) error {
	actor, ok := linkedca.AdminFromContext(ctx)
	if !ok || actor.GetType() != linkedca.Admin_SUPER_ADMIN {
		return NewError(ErrorUnauthorizedType, "profile changes require a super administrator")
	}
	return nil
}

type profileDeleteKey struct{}

// WithProfileDeleteMatch forwards the exact strong If-Match value to the writer.
func WithProfileDeleteMatch(ctx context.Context, header string) context.Context {
	return context.WithValue(ctx, profileDeleteKey{}, header)
}

// CheckProfileDelete runs before removing related admins and again before CAS.
func CheckProfileDelete(ctx context.Context, revision string) error {
	header, _ := ctx.Value(profileDeleteKey{}).(string)
	if revision == "" && header == "" {
		return nil
	}
	if revision == "" || header != strconv.Quote(revision) {
		return NewError(ErrorConflictType, "current provisioner revision required")
	}
	return CheckProfileAdmin(ctx)
}
