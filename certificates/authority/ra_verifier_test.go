// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
)

func TestRAIssuanceVerifierScope(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	role := &config.RAOperationsConfig{
		Provisioner: "isolated",
		Key: config.RAPublicKey{
			Type: "OKP", Curve: "Ed25519", ID: "verifier", Algorithm: "EdDSA",
			X: base64.RawURLEncoding.EncodeToString(pub),
		},
	}
	key, err := role.VerificationKey()
	if err != nil {
		t.Fatal(err)
	}
	v := &provisioner.JWK{Type: "JWK", Name: role.Provisioner, ID: role.Provisioner, Key: key}
	a := &Authority{
		config:     &config.Config{AuthorityConfig: &config.AuthConfig{}, RAOperations: role},
		raVerifier: v,
	}
	if !a.activeRAIssuance(v, true, provisioner.IssueX509) {
		t.Fatal("dedicated verifier inactive")
	}
	clone := *v
	if a.activeX509Provisioner(v) || a.activeRAIssuance(&clone, true, provisioner.IssueX509) ||
		a.activeRAIssuance(v, false, provisioner.IssueX509) {
		t.Fatal("ordinary operation or verifier substitution accepted")
	}
	for _, op := range []provisioner.X509Operation{provisioner.RenewX509, provisioner.RekeyX509, provisioner.RevokeX509} {
		if a.activeRAIssuance(v, true, op) {
			t.Fatal("operation outside RA issuance accepted")
		}
	}
	a.config.AuthorityConfig.X509Profile = "ML-DSA-87"
	if a.activeRAIssuance(v, true, provisioner.IssueX509) {
		t.Fatal("unsupported issuer")
	}
	a.config.AuthorityConfig.X509Profile = ""
	role.Key.ID = "rotated"
	if a.activeRAIssuance(v, true, provisioner.IssueX509) {
		t.Fatal("stale key accepted")
	}
}
