// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"github.com/go-chi/chi/v5"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func staticMTCRoleConfig() *config.Config {
	return &config.Config{
		MTC: &config.MTCConfig{ProvisionerID: "acme/mtc-test"},
		AuthorityConfig: &config.AuthConfig{
			AuthorityID: uuid.NewString(),
			Provisioners: provisioner.List{
				&provisioner.ACME{Name: "mtc-test", Type: "ACME"},
			},
		},
	}
}

func TestSelectAuthorityRoleConfig(t *testing.T) {
	base := staticMTCRoleConfig()
	if _, err := selectAuthorityRole(base, &options{}); err != nil {
		t.Fatalf("static MTC configuration rejected: %v", err)
	}

	checks := map[string]func(*config.Config, *options){
		"X.509 issuer service": func(_ *config.Config, o *options) {
			o.issuerService = &IssuerService{}
		},
		"X.509 issuer plan": func(c *config.Config, _ *options) {
			c.Issuers = []byte(`[]`)
		},
		"admin API": func(c *config.Config, _ *options) {
			c.AuthorityConfig.EnableAdmin = true
		},
		"linked token": func(_ *config.Config, o *options) {
			o.linkedCAToken = "test-token"
		},
		"linked deployment": func(c *config.Config, _ *options) {
			c.AuthorityConfig.DeploymentType = "linked"
		},
		"hosted deployment": func(c *config.Config, _ *options) {
			c.AuthorityConfig.DeploymentType = "hosted"
		},
		"ACME PoP": func(c *config.Config, _ *options) {
			c.ACMEPoP = &config.ACMEPoPConfig{}
		},
		"SSH": func(c *config.Config, _ *options) {
			c.SSH = &config.SSHConfig{}
		},
		"second provisioner": func(c *config.Config, _ *options) {
			c.AuthorityConfig.Provisioners = append(c.AuthorityConfig.Provisioners,
				&provisioner.ACME{Name: "other", Type: "ACME"})
		},
		"wrong type": func(c *config.Config, _ *options) {
			c.AuthorityConfig.Provisioners = provisioner.List{
				&provisioner.JWK{Name: "mtc-test", Type: "JWK"},
			}
		},
		"wrong identity": func(c *config.Config, _ *options) {
			c.MTC.ProvisionerID = "acme/other"
		},
		"EAB required": func(c *config.Config, _ *options) {
			c.AuthorityConfig.Provisioners[0].(*provisioner.ACME).RequireEAB = true
		},
		"two MTC configurations": func(_ *config.Config, o *options) {
			o.mtc = &mtcOptions{ProvisionerID: "acme/mtc-test"}
		},
	}
	for name, change := range checks {
		t.Run(name, func(t *testing.T) {
			cfg := staticMTCRoleConfig()
			opt := &options{}
			change(cfg, opt)
			if _, err := selectAuthorityRole(cfg, opt); err == nil {
				t.Fatal("incompatible MTC configuration accepted")
			}
		})
	}

	classic := staticMTCRoleConfig()
	classic.MTC = nil
	classic.AuthorityConfig.EnableAdmin = true
	classic.AuthorityConfig.Provisioners = append(classic.AuthorityConfig.Provisioners,
		&provisioner.JWK{Name: "admin", Type: "JWK"})
	if _, err := selectAuthorityRole(classic, &options{}); err != nil {
		t.Fatalf("classic configuration changed: %v", err)
	}
}

func TestSelectAuthorityRole(t *testing.T) {
	classic := staticMTCRoleConfig()
	classic.MTC = nil
	classic.AuthorityConfig.EnableAdmin = true
	role, err := selectAuthorityRole(classic, &options{})
	if err != nil || role != classicAuthorityRole {
		t.Fatalf("classic role: %q, %v", role, err)
	}

	mtc := staticMTCRoleConfig()
	role, err = selectAuthorityRole(mtc, &options{})
	if err != nil || role != mtcAuthorityRole {
		t.Fatalf("MTC file role: %q, %v", role, err)
	}

	mtc.MTC = nil
	role, err = selectAuthorityRole(mtc, &options{
		mtc: &mtcOptions{ProvisionerID: "acme/mtc-test"},
	})
	if err != nil || role != mtcAuthorityRole {
		t.Fatalf("MTC option role: %q, %v", role, err)
	}

	if _, err := selectAuthorityRole(nil, &options{}); err == nil {
		t.Fatal("missing configuration selected a role")
	}
	if _, err := selectAuthorityRole(mtc, nil); err == nil {
		t.Fatal("missing options selected a role")
	}
}

func TestAuthorityRoleRoutes(t *testing.T) {
	classicOnly := []struct {
		method string
		path   string
	}{
		{"POST", "/sign"},
		{"POST", "/renew"},
		{"POST", "/rekey"},
		{"POST", "/revoke"},
		{"POST", "/ssh/sign"},
		{"POST", "/ssh/renew"},
		{"POST", "/ssh/revoke"},
		{"POST", "/ssh/rekey"},
		{"POST", "/ssh/config"},
		{"POST", "/ssh/config/host"},
		{"POST", "/ssh/check-host"},
		{"POST", "/ssh/bastion"},
		{"GET", "/provisioners/kid/encrypted-key"},
		{"GET", "/ssh/roots"},
		{"GET", "/ssh/federation"},
		{"GET", "/ssh/hosts"},
	}
	commonRead := []string{
		"/version", "/health", "/root/sha", "/crl", "/provisioners",
		"/roots", "/roots.pem", "/intermediates", "/intermediates.pem",
		"/federation",
	}
	for _, role := range []authorityRole{classicAuthorityRole, mtcAuthorityRole} {
		router := chi.NewRouter()
		if err := routeAuthorityAPI(router, role); err != nil {
			t.Fatal(err)
		}
		for _, prefix := range []string{"", "/1.0"} {
			for _, removed := range []struct {
				method string
				path   string
			}{
				{"POST", "/re-sign"},
				{"POST", "/sign-ssh"},
				{"GET", "/ssh/get-hosts"},
			} {
				if router.Match(chi.NewRouteContext(), removed.method, prefix+removed.path) {
					t.Errorf("role %q exposes removed route %s %s", role, removed.method, prefix+removed.path)
				}
			}
			for _, entry := range classicOnly {
				path := prefix + entry.path
				matched := router.Match(chi.NewRouteContext(), entry.method, path)
				if matched != (role == classicAuthorityRole) {
					t.Errorf("role %q, %s %s: matched=%t", role, entry.method, path, matched)
				}
			}
			for _, path := range commonRead {
				if !router.Match(chi.NewRouteContext(), "GET", prefix+path) {
					t.Errorf("role %q lacks GET %s", role, prefix+path)
				}
			}
		}
	}
	router := chi.NewRouter()
	if err := routeAuthorityAPI(router, authorityRole("unknown")); err == nil {
		t.Fatal("unknown role mounted direct routes")
	}
	if router.Match(chi.NewRouteContext(), "POST", "/sign") {
		t.Fatal("unknown role exposed the classic signing route")
	}
}

func TestMTCRoleRejectsBeforeOpeningDatabase(t *testing.T) {
	cfg := staticMTCRoleConfig()
	cfg.AuthorityConfig.EnableAdmin = true
	path := filepath.Join(t.TempDir(), "authority.db")
	cfg.DB = &db.Config{Type: "bbolt", DataSource: path}
	_, err := New(cfg)
	if err == nil || !strings.Contains(err.Error(), "static administration") {
		t.Fatalf("expected MTC role rejection, got %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("rejected role opened database: %v", err)
	}
}

func TestSQLMTCRoleRequiresAccessibleDatabase(t *testing.T) {
	cfg := staticMTCRoleConfig()
	cfg.DB = &db.Config{
		Type:       "postgresql",
		DataSource: "postgres://127.0.0.1:1/not-a-database",
	}
	_, err := New(cfg)
	if err == nil || strings.Contains(err.Error(),
		"requires PostgreSQL and MySQL qualification") {
		t.Fatalf("expected database connection refusal, got %v", err)
	}
}

func TestClassicReloadRefusesMTCConfiguration(t *testing.T) {
	dir := t.TempDir()
	cfg := mtcCATestConfig(t, dir)
	path := filepath.Join(dir, "ca.json")
	if err := cfg.Save(path); err != nil {
		t.Fatal(err)
	}
	instance, err := New(cfg, WithConfigFile(path), WithLocalStoreInitialization(true))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = instance.Stop() })
	previousAuthority := instance.auth
	previousServer := instance.srv

	caSigner, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	mirrorSigner, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	second := &provisioner.Duration{Duration: time.Second}
	cfg.MTC = &config.MTCConfig{
		ProvisionerID: "acme/mtc-test",
		CAID:          []byte{1},
		MirrorID:      []byte{2},
		LogNumber:     1,
		CAPublic:      caSigner.Public().(*mldsa.PublicKey).Bytes(),
		MirrorPublic:  mirrorSigner.Public().(*mldsa.PublicKey).Bytes(),
		SigningKey:    filepath.Join(dir, "unused-signing-key"),
		ViewStore: &db.Config{
			Type:       "bbolt",
			DataSource: filepath.Join(dir, "unused-view.db"),
		},
		GuardURL:         "https://localhost:1",
		MirrorURL:        "https://localhost:2",
		TransportRoot:    filepath.Join(dir, "unused-transport-root"),
		GuardClientCert:  filepath.Join(dir, "unused-guard-cert"),
		GuardClientKey:   filepath.Join(dir, "unused-guard-key"),
		MirrorClientCert: filepath.Join(dir, "unused-mirror-cert"),
		MirrorClientKey:  filepath.Join(dir, "unused-mirror-key"),
		MaxEntries:       1, MaxBatch: 1, MaxOutstanding: 1,
		CompletionPageSize:        1,
		CheckpointInterval:        second,
		LandmarkCadence:           second,
		LandmarkInterval:          second,
		MaxLifetime:               &provisioner.Duration{Duration: time.Hour},
		CompletionInterval:        second,
		TransportTimeout:          second,
		TransportMaxRequestBytes:  1,
		TransportMaxResponseBytes: 1,
	}
	if err := cfg.Save(path); err != nil {
		t.Fatal(err)
	}
	if _, err := config.LoadConfiguration(path); err != nil {
		t.Fatalf("new MTC configuration is not valid input for reload: %v", err)
	}
	if err := instance.Reload(); err == nil ||
		!strings.Contains(err.Error(), "authority role cannot change") {
		t.Fatalf("classic authority accepted MTC reload: %v", err)
	}
	if instance.auth != previousAuthority || instance.srv != previousServer ||
		instance.role != classicAuthorityRole {
		t.Fatal("rejected role change replaced the running authority")
	}
}
