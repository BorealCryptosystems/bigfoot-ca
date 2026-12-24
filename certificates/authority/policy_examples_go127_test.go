// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package authority

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"
)

// Submit one verified request through both real provisioner templates on
// the same issuer. Only the configured subject usage changes.
func testMixedPolicyExamples(t *testing.T, a *Authority, intermediate *x509.Certificate) {
	t.Helper()
	cfg, err := config.LoadConfiguration(filepath.Join("..", "..", "docs", "examples", "mixed-policy.json"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AuthorityConfig.X509Profile != a.config.AuthorityConfig.X509Profile || len(cfg.AuthorityConfig.Provisioners) != 2 {
		t.Fatal("mixed example does not match the fixture")
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	csr, err := x509util.CreateCertificateRequest("example.test", []string{"example.test"}, key)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range cfg.AuthorityConfig.Provisioners {
		p := entry.(*provisioner.ACME)
		t.Run(p.Name, func(t *testing.T) {
			pc, err := a.generateProvisionerConfig(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if err := p.Init(pc); err != nil {
				t.Fatal(err)
			}
			if err := a.provisioners.Store(p); err != nil {
				t.Fatal(err)
			}
			opts, err := p.AuthorizeSign(t.Context(), "")
			if err != nil {
				t.Fatal(err)
			}
			data := x509util.NewTemplateData()
			data.SetCommonName(csr.Subject.CommonName)
			data.SetSubjectAlternativeNames(x509util.SubjectAlternativeName{Type: x509util.DNSType, Value: "example.test"})
			tpl, err := provisioner.CustomTemplateOptions(p.GetOptions(), data, x509util.DefaultLeafTemplate)
			if err != nil {
				t.Fatal(err)
			}
			opts = append(opts, tpl)
			req := provisioner.SignOptions{NotAfter: provisioner.NewTimeDuration(time.Now().Add(30 * time.Minute))}
			chain, err := a.SignWithContext(t.Context(), csr, req, opts...)
			if err != nil {
				t.Fatal(err)
			}
			want, other := x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth
			if p.Name == "server" {
				want, other = other, want
			}
			if len(chain) != 2 || !bytes.Equal(chain[0].RawSubjectPublicKeyInfo, csr.RawSubjectPublicKeyInfo) ||
				chain[0].CheckSignatureFrom(intermediate) != nil || !slices.Equal(chain[0].ExtKeyUsage, []x509.ExtKeyUsage{want}) ||
				chain[0].KeyUsage != x509.KeyUsageDigitalSignature || !slices.Equal(chain[0].DNSNames, csr.DNSNames) {
				t.Fatal("mixed policy example produced the wrong identity or usages")
			}
			override := provisioner.CertificateEnforcerFunc(func(c *x509.Certificate) error { c.ExtKeyUsage = []x509.ExtKeyUsage{other}; return nil })
			if denied, err := a.SignWithContext(t.Context(), csr, req, append(opts, override)...); err == nil || len(denied) != 0 {
				t.Fatal("wrong rendered usage was accepted")
			}
		})
	}
}
