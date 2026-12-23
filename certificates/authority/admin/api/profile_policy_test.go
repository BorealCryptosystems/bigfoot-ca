// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"testing"

	"github.com/smallstep/linkedca"
	"google.golang.org/protobuf/proto"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
)

func TestJWKSignaturePolicyAdminLifecycle(t *testing.T) {
	ctx, store, _ := localProvisionerContext(t)
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	cfg := &config.Config{
		SkipValidation: true,
		AuthorityConfig: &config.AuthConfig{
			EnableAdmin: true,
			X509Profile: "id-MLDSA44-Ed25519-SHA512",
		},
	}
	cfg.Init()
	a, err := authority.New(cfg, authority.WithSkipInit(), authority.WithAdminDB(store))
	check(err)
	check(a.ReloadAdminResources(ctx))
	public, private, err := ed25519.GenerateKey(rand.Reader)
	check(err)
	clear(private)
	encoded, err := json.Marshal(&jose.JSONWebKey{Key: public, KeyID: "test-key", Use: "sig", Algorithm: "EdDSA"})
	check(err)
	const other = "id-MLDSA65-ECDSA-P256-SHA512"
	p := &linkedca.Provisioner{
		Type: linkedca.Provisioner_JWK,
		Name: "signature",
		Details: &linkedca.ProvisionerDetails{
			Data: &linkedca.ProvisionerDetails_JWK{
				JWK: &linkedca.JWKProvisioner{
					PublicKey:       encoded,
					SignaturePolicy: &linkedca.SignaturePolicy{AllowedProfiles: []string{other}},
				},
			},
		},
	}
	ordinary := linkedca.NewContextWithAdmin(ctx, &linkedca.Admin{Type: linkedca.Admin_ADMIN})
	if err := a.StoreProvisioner(ordinary, p); err == nil {
		t.Fatal("ordinary administrator set the allowlist")
	}
	check(a.StoreProvisioner(ctx, p))
	saved, err := store.GetProvisioner(ctx, p.Id)
	check(err)
	rev := saved.Details.GetJWK().PolicyRevision
	if rev == "" {
		t.Fatal("missing JWK policy revision")
	}
	check(a.ReloadAdminResources(ctx))
	cached, err := a.LoadProvisionerByName(p.Name)
	check(err)
	jwk := cached.(*provisioner.JWK)
	if jwk.PolicyRevision != rev || jwk.SignaturePolicy == nil || len(jwk.SignaturePolicy.AllowedProfiles) != 1 ||
		jwk.SignaturePolicy.AllowedProfiles[0] != other {
		t.Fatal("JWK policy lost on reload")
	}
	roundtrip, err := authority.ProvisionerToLinkedca(cached)
	check(err)
	roundtrip.Details.GetJWK().SignaturePolicy.AllowedProfiles[0] = "changed"
	if jwk.SignaturePolicy.AllowedProfiles[0] != other {
		t.Fatal("policy aliased the cached key")
	}
	update := proto.Clone(saved).(*linkedca.Provisioner)
	update.Details.GetJWK().SignaturePolicy = nil
	if err := a.UpdateProvisioner(ctx, update); err == nil {
		t.Fatal("lost policy accepted")
	}
	update.Details.GetJWK().DisableSignaturePolicy = true
	check(a.UpdateProvisioner(ctx, update))
	if err := a.UpdateProvisioner(ctx, saved); err == nil {
		t.Fatal("stale signature policy restored")
	}
	check(a.ReloadAdminResources(ctx))
	cached, err = a.LoadProvisionerByName(p.Name)
	check(err)
	jwk = cached.(*provisioner.JWK)
	if jwk.PolicyRevision == "" || jwk.PolicyRevision == rev || jwk.SignaturePolicy != nil {
		t.Fatal("disabled signature policy not durable")
	}
}
