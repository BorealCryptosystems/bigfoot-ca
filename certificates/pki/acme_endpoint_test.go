// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package pki

import (
	"bytes"
	"testing"

	authconfig "github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
)

func TestPKIGenerationRequiresExplicitACMEEndpoint(t *testing.T) {
	p, err := New(apiv1.Options{Type: apiv1.SoftCAS, IsCreator: true}, WithHelm())
	if err != nil {
		t.Fatal(err)
	}
	if cfg, err := p.GenerateConfig(); err == nil || cfg != nil {
		t.Fatalf("CA configuration generated without an ACME endpoint: %v", err)
	}
	var output bytes.Buffer
	if err := p.WriteHelmTemplate(&output); err == nil || output.Len() != 0 {
		t.Fatalf("Helm configuration generated without an ACME endpoint: %v", err)
	}
}

func TestPKIGenerationRejectsModifierChangingACMEOrigin(t *testing.T) {
	p, err := New(apiv1.Options{Type: apiv1.SoftCAS, IsCreator: true}, WithHelm(),
		WithDeploymentType(LinkedDeployment),
		WithACMEAddress("127.0.0.1:9001"),
		WithACMEPublicURL("https://ca.example.test:9001"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg, err := p.GenerateConfig(func(cfg *authconfig.Config) error {
		cfg.ACMEPublicURL = "http://attacker.example.test"
		return nil
	}); err == nil || cfg != nil {
		t.Fatalf("modifier emitted invalid ACME origin: %v", err)
	}
}
