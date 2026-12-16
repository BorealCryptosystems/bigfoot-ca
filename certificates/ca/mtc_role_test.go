// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
)

func staticMTCRoleConfig() *config.Config {
	return &config.Config{
		MTC: &config.MTCConfig{ProvisionerID: "acme/mtc-test"},
		AuthorityConfig: &config.AuthConfig{
			Provisioners: provisioner.List{
				&provisioner.ACME{Name: "mtc-test", Type: "ACME"},
			},
		},
	}
}

func TestValidateMTCRoleConfig(t *testing.T) {
	base := staticMTCRoleConfig()
	if err := validateMTCRoleConfig(base, &options{}); err != nil {
		t.Fatalf("static MTC configuration rejected: %v", err)
	}

	checks := map[string]func(*config.Config, *options){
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
		"two MTC configurations": func(_ *config.Config, o *options) {
			o.mtc = &mtcOptions{ProvisionerID: "acme/mtc-test"}
		},
	}
	for name, change := range checks {
		t.Run(name, func(t *testing.T) {
			cfg := staticMTCRoleConfig()
			opt := &options{}
			change(cfg, opt)
			if err := validateMTCRoleConfig(cfg, opt); err == nil {
				t.Fatal("incompatible MTC configuration accepted")
			}
		})
	}

	classic := staticMTCRoleConfig()
	classic.MTC = nil
	classic.AuthorityConfig.EnableAdmin = true
	classic.AuthorityConfig.Provisioners = append(classic.AuthorityConfig.Provisioners,
		&provisioner.JWK{Name: "admin", Type: "JWK"})
	if err := validateMTCRoleConfig(classic, &options{}); err != nil {
		t.Fatalf("classic configuration changed: %v", err)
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

func TestUnqualifiedSQLMTCRoleRejectsBeforeDatabaseAccess(t *testing.T) {
	cfg := staticMTCRoleConfig()
	cfg.DB = &db.Config{
		Type:       "postgresql",
		DataSource: "postgres://127.0.0.1:1/not-a-database",
	}
	_, err := New(cfg)
	if err == nil || !strings.Contains(err.Error(),
		"requires PostgreSQL and MySQL qualification") {
		t.Fatalf("expected SQL MTC qualification refusal, got %v", err)
	}
}
