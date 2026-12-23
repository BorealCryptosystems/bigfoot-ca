// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"errors"
	"net/http"

	"github.com/smallstep/linkedca"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api/render"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin"
	adminDB "github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin/db/nosql"
)

func isLocalAdminStore(ctx context.Context) bool {
	store, _ := admin.FromContext(ctx)
	_, local := store.(*adminDB.DB)
	return local
}

func requireAuthorityPolicyWriter(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		if r.Method != http.MethodGet && isLocalAdminStore(ctx) {
			if actor, ok := linkedca.AdminFromContext(ctx); !ok || actor.GetType() != linkedca.Admin_SUPER_ADMIN {
				render.Error(w, r, admin.NewError(admin.ErrorUnauthorizedType,
					"authority policy changes require a super administrator"))
				return
			}
		}
		next(w, r)
	}
}

// requireScopedPolicyAdmin is applied after token or proof authentication
// and before resolving any resource in the protected namespace.
func requireScopedPolicyAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		ctx := r.Context()
		if err := blockLinkedCA(ctx); err != nil {
			render.Error(w, r, err)
			return
		}
		if local, ok := admin.MustFromContext(ctx).(*adminDB.DB); ok {
			if !local.SupportsScopedPolicies() {
				render.Error(w, r, admin.NewError(admin.ErrorNotImplementedType,
					"scoped policies require an exclusive local administration store"))
				return
			}
			actor, ok := linkedca.AdminFromContext(ctx)
			if !ok || actor.GetType() != linkedca.Admin_SUPER_ADMIN {
				render.Error(w, r, admin.NewError(admin.ErrorUnauthorizedType,
					"scoped policy administration requires a super administrator"))
				return
			}
		}
		next(w, r)
	}
}

func snapshotProvisionerPolicy(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		if isLocalAdminStore(ctx) {
			prov := linkedca.MustProvisionerFromContext(ctx)
			if prov.GetType() == linkedca.Provisioner_SSHPOP {
				render.Error(w, r, admin.NewError(admin.ErrorNotImplementedType,
					"SSHPOP does not apply provisioner name policies"))
				return
			}
			ctx = adminDB.WithPolicySnapshot(ctx, prov)
		}
		next(w, r.WithContext(ctx))
	}
}

// The CLI initializes empty SSH and X.509 submessages. Ignore only the
// empty placeholders. Never discard rules that the destination cannot store.
func validateScopedPolicy(ctx context.Context, p *linkedca.Policy, account bool) error {
	if !isLocalAdminStore(ctx) {
		return validatePolicy(p)
	}
	if p.X509 == nil && p.Ssh == nil {
		return errors.New("a policy section is required")
	}
	prov := linkedca.MustProvisionerFromContext(ctx)
	host, user := p.GetSsh().GetHost(), p.GetSsh().GetUser()
	hostRules := false
	for _, names := range []*linkedca.SSHHostNames{host.GetAllow(), host.GetDeny()} {
		hostRules = hostRules || len(names.GetDns())+len(names.GetIps())+len(names.GetPrincipals()) != 0
	}
	userRules := false
	for _, names := range []*linkedca.SSHUserNames{user.GetAllow(), user.GetDeny()} {
		userRules = userRules || len(names.GetEmails())+len(names.GetPrincipals()) != 0
	}
	switch prov.GetType() {
	case linkedca.Provisioner_ACME, linkedca.Provisioner_SCEP:
		if hostRules || userRules || p.X509 == nil {
			return errors.New("this provisioner only supports X.509 policies")
		}
		p.Ssh = nil
	case linkedca.Provisioner_AWS, linkedca.Provisioner_AZURE, linkedca.Provisioner_NEBULA:
		if userRules {
			return errors.New("this provisioner does not support SSH user rules")
		}
	}
	x509Rules := false
	for _, names := range []*linkedca.X509Names{p.GetX509().GetAllow(), p.GetX509().GetDeny()} {
		other := len(names.GetCommonNames()) + len(names.GetEmails()) + len(names.GetUris())
		if account && other != 0 {
			return errors.New("external account policies only support DNS and IP rules")
		}
		x509Rules = x509Rules || len(names.GetDns())+len(names.GetIps())+other != 0
	}
	if !hostRules && !userRules && !x509Rules {
		return errors.New("a name rule is required to activate a policy")
	}
	return validatePolicy(p)
}

func withEABDisableCheck(ctx context.Context) context.Context {
	return adminDB.WithEABDisableCheck(ctx, func(id string) error {
		store, ok := acme.DatabaseFromContext(ctx)
		if !ok || store == nil {
			return admin.NewErrorISE("EAB storage is unavailable")
		}
		keys, cursor, err := store.GetExternalAccountKeys(ctx, id, "", 1)
		if err != nil {
			return admin.NewErrorISE("cannot verify external account keys")
		}
		if len(keys) != 0 || cursor != "" {
			return admin.NewError(admin.ErrorConflictType, "cannot disable EAB with registered keys")
		}
		return nil
	})
}

func createEABKey(ctx context.Context, store acme.DB, id, reference string) (*acme.ExternalAccountKey, error) {
	local, _ := admin.FromContext(ctx)
	if db, ok := local.(*adminDB.DB); !ok || !db.SupportsScopedPolicies() {
		return store.CreateExternalAccountKey(ctx, id, reference)
	}
	auth, ok := authority.FromContext(ctx)
	if !ok {
		return nil, admin.NewErrorISE("authority is unavailable")
	}
	var key *acme.ExternalAccountKey
	err := auth.WithEABProvisioner(id, func() error {
		var createErr error
		key, createErr = store.CreateExternalAccountKey(ctx, id, reference)
		return createErr
	})
	return key, err
}

type accountPolicyKey struct{}

func saveAccountPolicy(ctx context.Context, provisionerID string, key *acme.ExternalAccountKey) error {
	store := acme.MustDatabaseFromContext(ctx)
	if !isLocalAdminStore(ctx) {
		return store.UpdateExternalAccountKey(ctx, provisionerID, key)
	}
	conditional, ok := store.(interface {
		CompareAndSwapExternalAccountPolicy(context.Context, string, *acme.ExternalAccountKey, *acme.Policy) error
	})
	before, present := ctx.Value(accountPolicyKey{}).(*acme.Policy)
	if !ok || !present {
		return errors.New("conditional external account policy storage unavailable")
	}
	err := conditional.CompareAndSwapExternalAccountPolicy(ctx, provisionerID, key, before)
	if errors.Is(err, acme.ErrEABPolicyConflict) {
		return admin.NewError(admin.ErrorConflictType, "external account policy has changed")
	}
	return err
}
