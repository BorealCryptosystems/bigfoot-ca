// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package mandate

import (
	"context"
	"crypto/x509"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
)

func TestMandateBindings(t *testing.T) {
	ctx := provisioner.NewContextWithMethod(t.Context(), provisioner.SignMethod)
	ssh := provisioner.NewContextWithMethod(t.Context(), provisioner.SignIdentityMethod)
	der := []byte("authenticated request")
	request := &x509.CertificateRequest{Raw: der}
	p := &provisioner.SCEP{}
	other := &provisioner.X5C{}
	opts := []provisioner.SignOption{p}
	token := "public transaction reference"
	challenge := AfterChallenge(ctx, der, token)
	ok := BindSCEP(challenge, der, token, opts)
	if b, valid := Lookup(ok, request); !valid || b.Provider != p || b.Source != SCEP {
		t.Fatal("verified SCEP transaction lost")
	}
	for _, candidate := range []context.Context{
		BindSCEP(ctx, der, token, opts),
		BindSCEP(challenge, der, "other", opts),
		BindSCEP(challenge, []byte("different"), token, opts),
		BindSCEP(challenge, der, token, []provisioner.SignOption{p, other}),
		BindSCEP(challenge, der, token, []provisioner.SignOption{other}),
		BindSCEP(ok, der, "", opts),
		Bind(ssh, SCEP, der, token, opts),
		Bind(ctx, SSHIdentity, der, token, opts),
		Bind(ctx, X5CProof, der, token, opts),
		Bind(ctx, Source("unknown"), der, token, opts),
		provisioner.NewContextWithMethod(ok, provisioner.RenewMethod),
	} {
		if _, valid := Lookup(candidate, request); valid {
			t.Fatal("invalid mandate accepted")
		}
	}
	if _, valid := Lookup(ok, &x509.CertificateRequest{Raw: []byte("substitution")}); valid {
		t.Fatal("CSR substitution accepted")
	}
	if _, valid := Lookup(Bind(ctx, X5CProof, der, token, []provisioner.SignOption{other}), request); !valid {
		t.Fatal("X5C proof lost")
	}
	if _, valid := Lookup(Bind(ssh, SSHIdentity, der, token, []provisioner.SignOption{&provisioner.JWK{}}), request); !valid {
		t.Fatal("SSH identity lost")
	}
}
