// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
)

func TestKEMFileRequiresPoPBeforeStoreOpen(t *testing.T) {
	cfg, err := config.LoadConfiguration("testdata/ca.json")
	if err != nil {
		t.Fatal(err)
	}
	cfg.DB = &db.Config{Type: "bbolt", DataSource: filepath.Join(t.TempDir(), "authority.db")}
	cfg.ACMEPoP = nil
	cfg.AuthorityConfig.Provisioners = append(cfg.AuthorityConfig.Provisioners, &provisioner.ACME{
		Type: "ACME", Name: "kem",
		KEMEnrollment: &provisioner.KEMEnrollment{
			AllowedMethods: []string{"acme-pop-01"}, DefaultMethod: "acme-pop-01", RequireCryptographicProof: true,
		},
		KEMPolicy: &provisioner.KEMPolicy{AllowedProfiles: []string{"ML-KEM-768"}},
	})
	if _, err := New(cfg); err == nil || !strings.Contains(err.Error(), "configured acmePoP") {
		t.Fatalf("unavailable PoP service was not refused: %v", err)
	}
	if _, err := os.Stat(cfg.DB.DataSource); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("failed startup accessed the store")
	}
}

func TestDeferredKEMEnrollmentPolicy(t *testing.T) {
	for _, method := range []string{"rfc9883", "cmp", "offline", "import"} {
		t.Run(method, func(t *testing.T) {
			p := &provisioner.ACME{
				Type: "ACME", Name: "unsupported",
				KEMEnrollment: &provisioner.KEMEnrollment{
					AllowedMethods:            []string{method},
					DefaultMethod:             method,
					RequireCryptographicProof: true,
				},
				KEMPolicy: &provisioner.KEMPolicy{AllowedProfiles: []string{"ML-KEM-768"}},
			}
			if p.ValidateKEMPolicy(false) == nil || p.PoPEnabled() || p.AllowsPoPProfile("ML-KEM-768") {
				t.Fatal("unimplemented enrollment method enabled")
			}
			cfg, err := config.LoadConfiguration("testdata/ca.json")
			if err != nil {
				t.Fatal(err)
			}
			cfg.DB = &db.Config{Type: "bbolt", DataSource: filepath.Join(t.TempDir(), "new.db")}
			cfg.AuthorityConfig.Provisioners = append(cfg.AuthorityConfig.Provisioners, p)
			checkFile := func() {
				t.Helper()
				raw, err := json.Marshal(cfg)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := config.ParseConfigurationBytes(raw, "deferred.json"); err == nil || !strings.Contains(err.Error(), "KEM enrollment requires explicit ACME PoP-01") {
					t.Fatalf("missing enrollment policy refusal: %v", err)
				}
				if _, err := os.Stat(cfg.DB.DataSource); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("unsupported policy accessed the store")
				}
			}
			checkFile()
			p.KEMEnrollment.DefaultMethod = "acme-pop-01"
			p.KEMEnrollment.AllowedMethods = []string{"acme-pop-01", method}
			checkFile()
		})
	}
}

// The caller reuses this valid CSR and unspent OTT for a successful signature
// after each refusal. The CA database is a fresh, private bbolt test store.
func checkDeferredKEMRoutes(t *testing.T, client *http.Client, caAddr, acmeAddr string, instance *CA, validSign []byte) {
	t.Helper()
	store := instance.auth.GetDatabase().(*db.DB)
	counts := func() map[string]int {
		t.Helper()
		out := make(map[string]int)
		for _, bucket := range []string{"used_ott", "x509_certs", "x509_certs_data", "acme_order_core_v3", "acme_order_state_v3", "acme_certs", "acme_pop_trace", "acme_pop_trace_der", "acme_pop_active"} {
			records, err := store.List([]byte(bucket))
			if err != nil {
				t.Fatalf("inventory %s: %v", bucket, err)
			}
			out[bucket] = len(records)
		}
		return out
	}
	before := counts()
	call := func(addr, method, path string, body []byte, status int) []byte {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), method, "https://"+addr+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if addr == acmeAddr {
			req.Host = strings.TrimPrefix(instance.auth.GetConfig().ACMEPublicURL, "https://")
		}
		if len(body) != 0 {
			req.Header.Set("Content-Type", "application/json")
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != status || res.Request.URL.Path != path {
			t.Fatalf("%s %s returned HTTP %d, want %d without redirect", method, path, res.StatusCode, status)
		}
		payload, err := io.ReadAll(io.LimitReader(res.Body, 32769))
		if err != nil || len(payload) > 32768 {
			t.Fatal("invalid route response")
		}
		return payload
	}
	for _, addr := range []string{caAddr, acmeAddr} {
		for _, prefix := range []string{"", "/1.0"} {
			for _, route := range []string{"/kem/enroll", "/kem/cmp", "/kem/import", "/kem/offline", "/kem/operations"} {
				call(addr, http.MethodPost, prefix+route, []byte("{}"), http.StatusNotFound)
			}
			call(addr, http.MethodGet, prefix+"/kem/operations", nil, http.StatusNotFound)
			call(addr, http.MethodGet, prefix+"/kem/operations/unknown", nil, http.StatusNotFound)
		}
	}
	for _, prefix := range []string{"/acme/", "/2.0/acme/"} {
		directory := call(acmeAddr, http.MethodGet, prefix+"pop-reload-test/directory", nil, http.StatusOK)
		if !json.Valid(directory) || !bytes.Contains(directory, []byte(`"newOrder"`)) {
			t.Fatal("invalid ACME directory")
		}
		for _, forbidden := range []string{"/kem/", "rfc9883", "cmp", "offline", "popsupported"} {
			if strings.Contains(strings.ToLower(string(directory)), forbidden) {
				t.Fatalf("unexpected directory capability %s", forbidden)
			}
		}
	}
	t.Log("deferred KEM routes absent on both listeners and unadvertised on both ACME directories")
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(validSign, &fields); err != nil {
		t.Fatal(err)
	}
	for field, value := range map[string]string{
		"kemEnrollment": `"rfc9883"`,
		"kemMethod":     `"cmp"`,
		"enrollment":    `{"method":"offline"}`,
		"pop":           "true",
		"popKey":        `"AA"`,
	} {
		fields[field] = json.RawMessage(value)
		body, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		delete(fields, field)
		for _, path := range []string{"/sign", "/1.0/sign"} {
			t.Run("refuse-"+field+path, func(t *testing.T) {
				call(caAddr, http.MethodPost, path, body, http.StatusBadRequest)
			})
		}
	}
	if !reflect.DeepEqual(before, counts()) {
		t.Fatal("rejected enrollment changed certificate, order, trace or token state")
	}
}
