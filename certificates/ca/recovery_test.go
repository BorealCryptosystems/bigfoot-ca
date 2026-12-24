// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/sha256"
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/maintenancetest"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/poprepair"
	"github.com/smallstep/nosql"
)

func TestColdRestorationGate(t *testing.T) {
	dir := t.TempDir()
	maintenancetest.PrivateDirectory(t, dir)
	cfg, err := config.LoadConfiguration("testdata/ca.json")
	if err != nil {
		t.Fatal(err)
	}
	cfg.DB = &db.Config{Type: "bbolt", DataSource: filepath.Join(dir, "authority.db")}
	cfg.AuthorityConfig.AuthorityID = "4b06747d-cb33-498e-88ed-c38c660bcb8a"
	cfg.AuthorityConfig.Provisioners = append(cfg.AuthorityConfig.Provisioners, &provisioner.ACME{Name: "recovery", Type: "ACME"})
	cfg.ACMEPoP = &config.ACMEPoPConfig{MaxActiveOrders: 4, MaxActivePerAccount: 2, MaxStoredOrderBytes: 32 << 10, SweepBatchSize: 1, SweepIntervalSeconds: 60}
	cfg.CRL = &config.CRLConfig{Enabled: true}
	ca, err := New(cfg, WithKEMStoreInitialization(true))
	if err != nil {
		t.Fatal(err)
	}
	if err := ca.Stop(); err != nil {
		t.Fatal(err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	old, err := os.ReadFile(cfg.DB.DataSource)
	must(err)
	ca, err = New(cfg)
	must(err)
	store := ca.auth.GetDatabase().(*db.DB)
	table, key := []byte("acme_pop_trace_der"), []byte("serial/107")
	binding := sha256.Sum256([]byte("bound reservation"))
	_, swapped, err := store.CmpAndSwap(table, key, nil, binding[:])
	must(err)
	if !swapped {
		t.Fatal("reservation not recorded")
	}
	must(store.Revoke(&db.RevokedCertificateInfo{Serial: "106", RevokedAt: time.Now().UTC(), ExpiresAt: time.Now().Add(time.Hour)}))
	must(ca.auth.GenerateCertificateRevocationList())
	verify := func(instance *CA) int64 {
		t.Helper()
		crl, err := instance.auth.GetCertificateRevocationList()
		must(err)
		parsed, err := x509.ParseRevocationList(crl.Data)
		must(err)
		must(parsed.CheckSignatureFrom(instance.auth.GetIntermediateCertificates()[0]))
		if len(parsed.RevokedCertificateEntries) != 1 || parsed.RevokedCertificateEntries[0].SerialNumber.String() != "106" || parsed.Number.Int64() != crl.Number {
			t.Fatal("incomplete or misnumbered CRL")
		}
		return crl.Number
	}
	previous := verify(ca)
	must(ca.Stop())
	pin, err := poprepair.RecoveryDigest(cfg)
	must(err)
	current, err := os.ReadFile(cfg.DB.DataSource)
	must(err)
	refuse := func(t *testing.T) {
		t.Helper()
		instance, err := New(cfg)
		if err == nil || instance != nil {
			if instance != nil {
				if err := instance.Stop(); err != nil {
					t.Fatal(err)
				}
			}
			t.Fatal("restored state exposed listener handlers")
		}
	}
	for _, loss := range []string{"old-copy", "reservation", "revocation", "crl"} {
		t.Run(loss, func(t *testing.T) {
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			location := filepath.Join(dir, loss+".db")
			before := cfg.DB.DataSource
			defer func() { cfg.DB.DataSource = before }()
			cfg.DB.DataSource = location
			if loss == "old-copy" {
				must(os.WriteFile(location, old, 0600))
			} else {
				must(os.WriteFile(location, current, 0600))
				raw, err := nosql.New("bbolt", location)
				must(err)
				switch loss {
				case "reservation":
					must(raw.Del(table, key))
				case "revocation":
					must(raw.Del([]byte("revoked_x509_certs"), []byte("106")))
				case "crl":
					must(raw.Del([]byte("x509_crl"), []byte("crl")))
				}
				must(raw.Close())
			}
			beforeDigest, err := poprepair.RecoveryDigest(cfg)
			must(err)
			cfg.Restoration = "suspended"
			refuse(t)
			cfg.Restoration = pin
			refuse(t)
			afterDigest, err := poprepair.RecoveryDigest(cfg)
			must(err)
			if beforeDigest != afterDigest {
				t.Fatal("rejected recovery mutated the isolated copy")
			}
		})
	}
	cfg.Restoration = pin
	reconciled, err := New(cfg)
	must(err)
	defer func() { must(reconciled.Stop()) }()
	restored := reconciled.auth.GetDatabase().(*db.DB)
	_, swapped, err = restored.CmpAndSwap(table, key, nil, binding[:])
	must(err)
	if swapped {
		t.Fatal("previously committed serial reused")
	}
	revoked, err := restored.IsRevoked("106")
	must(err)
	if !revoked {
		t.Fatal("durable revocation lost")
	}
	must(reconciled.auth.GenerateCertificateRevocationList())
	if next := verify(reconciled); next <= previous {
		t.Fatal("CRL number did not advance")
	}
}
