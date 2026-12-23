// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"context"
	"crypto/x509"
	"path/filepath"
	"sync"
	"testing"

	"github.com/smallstep/linkedca"
	"github.com/smallstep/nosql"
	"golang.org/x/crypto/ssh"

	adminDB "github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/policy"
)

func TestScopedPolicyIntersection(t *testing.T) {
	ctx := context.Background()
	raw, err := nosql.New("bbolt", filepath.Join(t.TempDir(), "admin.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := raw.Close(); err != nil {
			t.Error(err)
		}
	}()
	store, err := adminDB.New(raw, "test")
	if err != nil {
		t.Fatal(err)
	}
	static := &policy.Options{
		X509: &policy.X509PolicyOptions{DeniedNames: &policy.X509NameOptions{DNSDomains: []string{"static.example.org"}}},
		SSH:  &policy.SSHPolicyOptions{User: &policy.SSHUserCertificateOptions{DeniedNames: &policy.SSHNameOptions{Principals: []string{"root"}}}},
	}
	a := &Authority{
		adminDB: store,
		config:  &config.Config{AuthorityConfig: &config.AuthConfig{EnableAdmin: true, Policy: static}},
	}
	reload := func() {
		t.Helper()
		if err := a.reloadPolicyEngines(ctx); err != nil {
			t.Fatal(err)
		}
	}
	check := func(name string, allow bool) {
		t.Helper()
		if (a.AreSANsAllowed(ctx, []string{name}) == nil) != allow ||
			(a.isAllowedToSignX509Certificate(&x509.Certificate{DNSNames: []string{name}}) == nil) != allow {
			t.Errorf("unexpected authority decision for %q", name)
		}
	}
	reload()
	check("static.example.org", false)
	dynamic := &linkedca.Policy{X509: &linkedca.X509Policy{Deny: &linkedca.X509Names{Dns: []string{"dynamic.example.org"}}}}
	if err := store.CreateAuthorityPolicy(ctx, dynamic); err != nil {
		t.Fatal(err)
	}
	reload()
	check("static.example.org", false)
	check("dynamic.example.org", false)
	check("allowed.example.org", true)
	if err := a.isAllowedToSignSSHCertificate(&ssh.Certificate{CertType: ssh.UserCert, ValidPrincipals: []string{"root"}}); err == nil {
		t.Fatal("dynamic policy dropped configured SSH restrictions")
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			check("static.example.org", false)
			check("dynamic.example.org", false)
		}
	}()
	for i := 0; i < 10; i++ {
		if err := a.reloadPolicyEngines(ctx); err != nil {
			t.Error(err)
		}
	}
	wg.Wait()
	if err := store.DeleteAuthorityPolicy(ctx); err != nil {
		t.Fatal(err)
	}
	reload()
	check("static.example.org", false)
	check("dynamic.example.org", true)
}
