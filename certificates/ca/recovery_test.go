// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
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
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			exerciseColdRestoration(t, driver)
		})
	}
}

func exerciseColdRestoration(t *testing.T, driver string) {
	dir := t.TempDir()
	maintenancetest.PrivateDirectory(t, dir)
	cfg, err := config.LoadConfiguration("testdata/ca.json")
	if err != nil {
		t.Fatal(err)
	}
	cfg.DB = &db.Config{Type: driver, DataSource: filepath.Join(dir, "authority.db")}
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
	copyStore := func(t *testing.T, src, dst string) {
		t.Helper()
		if driver != "bbolt" {
			if err := os.CopyFS(dst, os.DirFS(src)); err != nil {
				t.Fatal(err)
			}
			return
		}
		data, err := os.ReadFile(src)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	old := filepath.Join(dir, "old.db")
	copyStore(t, cfg.DB.DataSource, old)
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
	verify := func(t *testing.T, instance *CA) int64 {
		t.Helper()
		must := func(err error) {
			t.Helper()
			if err != nil {
				t.Fatal(err)
			}
		}
		crl, err := instance.auth.GetCertificateRevocationList()
		must(err)
		parsed, err := x509.ParseRevocationList(crl.Data)
		must(err)
		must(parsed.CheckSignatureFrom(instance.auth.GetIntermediateCertificates()[0]))
		if len(parsed.RevokedCertificateEntries) != 1 || parsed.RevokedCertificateEntries[0].SerialNumber.String() != "106" || parsed.Number.Int64() != crl.Number {
			t.Fatal("incomplete or misnumbered CRL")
		}
		for _, path := range []string{"/crl", "/1.0/crl"} {
			response := httptest.NewRecorder()
			request := httptest.NewRequestWithContext(instance.srv.BaseContext(nil), http.MethodGet, path, nil)
			instance.srv.Handler.ServeHTTP(response, request)
			if response.Code != http.StatusOK || !bytes.Equal(response.Body.Bytes(), crl.Data) {
				t.Fatalf("published CRL at %s differs from the signed state: %d", path, response.Code)
			}
		}
		// An invalid ARI identifier stops at syntax validation, while a
		// well-formed unissued serial reaches the reconciled store.
		for _, prefix := range []string{"/acme/recovery", "/2.0/acme/recovery"} {
			for id, want := range map[string]int{"malformed": http.StatusBadRequest, "AQ.AIA": http.StatusNotFound} {
				response := httptest.NewRecorder()
				request := httptest.NewRequestWithContext(instance.acmeSrv.BaseContext(nil), http.MethodGet, cfg.ACMEPublicURL+prefix+"/renewal-info/"+id, nil)
				instance.acmeSrv.Handler.ServeHTTP(response, request)
				if response.Code != want {
					t.Fatalf("ARI %s returned %d, want %d", id, response.Code, want)
				}
			}
		}
		return crl.Number
	}
	previous := verify(t, ca)
	must(ca.Stop())
	pin, err := poprepair.RecoveryDigest(cfg)
	must(err)
	current := cfg.DB.DataSource
	refuse := func(t *testing.T) {
		t.Helper()
		if refused, err := New(cfg); err == nil || refused != nil {
			if refused != nil {
				if err := refused.Stop(); err != nil {
					t.Fatal(err)
				}
			}
			t.Fatal("restored copy opened through the public constructor")
		}
		// Check the receiver too. An initialization error must not leave
		// a usable authority, ACME reader or CRL handler behind.
		candidate := &CA{
			config:       cfg,
			opts:         new(options),
			compactStop:  make(chan struct{}),
			listenerGate: newListenerRequestGate(),
		}
		instance, err := candidate.Init(cfg)
		if err == nil || instance != nil || candidate.auth != nil || candidate.acmeDB != nil ||
			candidate.acmeSrv != nil || candidate.srv != nil || candidate.insecureSrv != nil {
			if instance != nil {
				if err := instance.Stop(); err != nil {
					t.Fatal(err)
				}
			}
			t.Fatal("restored state exposed listener handlers")
		}
		want := "restoration does not match the independent checkpoint"
		if cfg.Restoration == "suspended" {
			want = "authority suspended for offline reconciliation"
		}
		if err.Error() != want {
			t.Fatalf("restoration refused for the wrong reason: %v", err)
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
				copyStore(t, old, location)
			} else {
				copyStore(t, current, location)
				raw, err := nosql.New(driver, location)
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
			// Recover independently for each loss by using the known
			// complete copy. Never update the pin to fit the damaged data.
			cfg.DB.DataSource = filepath.Join(dir, loss+"-reconciled.db")
			copyStore(t, current, cfg.DB.DataSource)
			cfg.Restoration = pin
			reconciled, err := New(cfg)
			must(err)
			defer func() { must(reconciled.Stop()) }()
			restored := reconciled.auth.GetDatabase().(*db.DB)
			_, swapped, err := restored.CmpAndSwap(table, key, nil, binding[:])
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
			if next := verify(t, reconciled); next <= previous {
				t.Fatal("CRL number did not advance")
			}
		})
	}
}
