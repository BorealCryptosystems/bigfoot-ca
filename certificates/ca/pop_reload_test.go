// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/popkem"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/randutil"
	"github.com/smallstep/nosql/database"
)

func TestFailedSLHReloadRetainsClassicAndACME(t *testing.T) {
	cfg, err := authority.LoadConfiguration("testdata/ca.json")
	if err != nil {
		t.Fatal(err)
	}
	cfg.DB = &db.Config{
		Type: "bbolt", DataSource: filepath.Join(t.TempDir(), "ca.db"),
	}
	cfg.AuthorityConfig.Provisioners = append(cfg.AuthorityConfig.Provisioners,
		&provisioner.ACME{Name: "pop-reload-test", Type: "ACME"})
	classicKey, err := jose.GenerateJWK("EC", "P-256", jose.ES256,
		"sig", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	classicPublic := classicKey.Public()
	cfg.AuthorityConfig.Provisioners = append(cfg.AuthorityConfig.Provisioners,
		&provisioner.JWK{
			Name: "reload-classic", Type: "jwk", Key: &classicPublic,
		})
	cfg.ACMEPoP = &config.ACMEPoPConfig{
		MaxActiveOrders: 4, MaxActivePerAccount: 2,
		MaxStoredOrderBytes: 32 << 10,
		SweepBatchSize:      1, SweepIntervalSeconds: 30,
	}
	path := filepath.Join(t.TempDir(), "ca.json")
	write := func() {
		t.Helper()
		encoded, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, encoded, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write()
	initial, err := config.LoadConfiguration(path)
	if err != nil {
		t.Fatal(err)
	}
	instance, err := New(initial, WithConfigFile(path))
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", cfg.Address)
	if err != nil {
		t.Fatal(err)
	}
	runDone := make(chan error, 1)
	go func() { runDone <- instance.srv.Serve(listener) }()
	acmeListener, err := net.Listen("tcp", cfg.ACMEAddress)
	if err != nil {
		t.Fatal(err)
	}
	acmeRunDone := make(chan error, 1)
	go func() { acmeRunDone <- instance.acmeSrv.Serve(acmeListener) }()
	t.Cleanup(func() {
		if err := instance.Stop(); err != nil {
			t.Error(err)
		}
		select {
		case <-runDone:
		case <-time.After(5 * time.Second):
			t.Error("CA server did not terminate after Stop")
		}
		select {
		case <-acmeRunDone:
		case <-time.After(5 * time.Second):
			t.Error("ACME server did not terminate after Stop")
		}
	})
	rootPEM, err := os.ReadFile(cfg.Root[0])
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(rootPEM) {
		t.Fatal("test root is invalid")
	}
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		},
	}
	liveRoute := func(route string) {
		t.Helper()
		address := listener.Addr().String()
		if strings.HasPrefix(route, "/acme/") {
			address = acmeListener.Addr().String()
		}
		response, err := client.Get("https://" + address + route)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		if response.StatusCode == http.StatusNotFound || response.StatusCode >= 500 {
			t.Fatalf("live route %s = %d", route, response.StatusCode)
		}
	}
	before := instance.auth
	beforeWorker := instance.pop
	second, err := New(initial, WithDatabase(instance.auth.GetDatabase()))
	if err == nil {
		_ = second.Stop()
		t.Fatal("second CA acquired the active PoP database")
	}
	if !strings.Contains(err.Error(), "ACME PoP already has an active CA") ||
		instance.pop != beforeWorker {
		t.Fatalf("active PoP owner changed after competing CA: %v", err)
	}
	checkRoute := func(method, route, body string) {
		t.Helper()
		selected := instance.srv
		if strings.HasPrefix(route, "/acme/") {
			selected = instance.acmeSrv
		}
		req := httptest.NewRequest(method, "https://localhost"+route,
			strings.NewReader(body))
		req = req.WithContext(selected.BaseContext(nil))
		response := httptest.NewRecorder()
		selected.Handler.ServeHTTP(response, req)
		if response.Code == http.StatusNotFound || response.Code >= 500 {
			t.Fatalf("route %s after reload = %d", route, response.Code)
		}
	}
	signClassic := func() {
		t.Helper()
		signer, err := jose.NewSigner(jose.SigningKey{
			Algorithm: jose.ES256, Key: classicKey.Key,
		}, (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid",
			classicPublic.KeyID))
		if err != nil {
			t.Fatal(err)
		}
		jti, err := randutil.ASCII(32)
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC()
		claims := struct {
			jose.Claims
			SANS []string `json:"sans"`
		}{
			Claims: jose.Claims{
				Subject: "test.smallstep.com", Issuer: "reload-classic",
				NotBefore: jose.NewNumericDate(now),
				Expiry:    jose.NewNumericDate(now.Add(time.Minute)),
				Audience:  []string{"https://127.0.0.1:0/sign"},
				ID:        jti,
			},
			SANS: []string{"test.smallstep.com"},
		}
		ott, err := jose.Signed(signer).Claims(claims).Serialize()
		if err != nil {
			t.Fatal(err)
		}
		csr, err := getCSR(classicKey.Key)
		if err != nil {
			t.Fatal(err)
		}
		body, err := json.Marshal(&api.SignRequest{
			CsrPEM: api.CertificateRequest{CertificateRequest: csr},
			OTT:    ott,
		})
		if err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest(http.MethodPost,
			"https://127.0.0.1:0/sign", strings.NewReader(string(body)))
		request = request.WithContext(instance.srv.BaseContext(nil))
		response := httptest.NewRecorder()
		instance.srv.Handler.ServeHTTP(response, request)
		if response.Code != http.StatusCreated {
			t.Fatalf("classic signing after reload refused: HTTP %d",
				response.Code)
		}
		var signed api.SignResponse
		if err := json.Unmarshal(response.Body.Bytes(), &signed); err != nil ||
			signed.ServerPEM.Certificate == nil ||
			len(signed.ServerPEM.Certificate.Raw) == 0 {
			t.Fatalf("classic signing returned no certificate: %v", err)
		}
	}
	checkRoute(http.MethodGet, "/acme/pop-reload-test/directory", "")
	checkRoute(http.MethodPost, "/sign", "{}")
	liveRoute("/acme/pop-reload-test/directory")
	cfg.ACMEPoP.MaxActiveOrders++
	write()
	if err := instance.Reload(); err == nil ||
		!strings.Contains(err.Error(), "ACME PoP configuration cannot change") {
		t.Fatalf("mixed PoP configuration reload was accepted: %v", err)
	}
	if instance.auth != before || instance.pop != beforeWorker {
		t.Fatal("rejected PoP configuration replaced active services")
	}
	checkRoute(http.MethodGet, "/acme/pop-reload-test/directory", "")
	checkRoute(http.MethodPost, "/sign", "{}")
	liveRoute("/acme/pop-reload-test/directory")
	signClassic()
	cfg.ACMEPoP.MaxActiveOrders--
	cfg.AuthorityConfig.SLHProof = &config.SLHProofOptions{Enabled: true}
	cfg.AuthorityConfig.AuthorityID = ""
	write()
	if err := instance.Reload(); err == nil ||
		!strings.Contains(err.Error(), "authority.authorityId") {
		t.Fatalf("expected failure at SLH HTTP gate, got %v", err)
	}
	if instance.auth != before || instance.pop != beforeWorker {
		t.Fatal("failed reload replaced active services")
	}
	if _, err := before.GetDatabase().GetCertificate("missing"); !database.IsErrNotFound(err) {
		t.Fatalf("failed reload closed the borrowed database: %v", err)
	}
	checkRoute(http.MethodGet, "/acme/pop-reload-test/directory", "")
	checkRoute(http.MethodPost, "/sign", "{}")
	liveRoute("/acme/pop-reload-test/directory")
	signClassic()
	cfg.AuthorityConfig.SLHProof = nil
	write()
	if err := instance.Reload(); err != nil {
		t.Fatalf("unchanged PoP configuration reload failed: %v", err)
	}
	if instance.pop != beforeWorker || instance.auth == before {
		t.Fatal("unchanged PoP reload did not reuse worker and replace authority")
	}
	checkRoute(http.MethodGet, "/acme/pop-reload-test/directory", "")
	checkRoute(http.MethodPost, "/sign", "{}")
	liveRoute("/acme/pop-reload-test/directory")
}

func TestPoPCapacityReductionRequiresOperatorCorrection(t *testing.T) {
	cfg, err := authority.LoadConfiguration("testdata/ca.json")
	if err != nil {
		t.Fatal(err)
	}
	cfg.DB = &db.Config{
		Type: "bbolt", DataSource: filepath.Join(t.TempDir(), "ca.db"),
	}
	cfg.AuthorityConfig.Provisioners = append(cfg.AuthorityConfig.Provisioners,
		&provisioner.ACME{Name: "pop-reduction-test", Type: "ACME"})
	initialStore, err := db.OpenForRole(cfg.DB)
	if err != nil {
		t.Fatal(err)
	}
	if err := ensureAuthorityRole(initialStore, cfg, &options{}); err != nil {
		t.Fatal(err)
	}
	backend := initialStore
	adapter, err := acmeNoSQL.New(backend)
	if err != nil {
		t.Fatal(err)
	}
	if err := adapter.ConfigurePoP(2, 2, 32<<10); err != nil {
		t.Fatal(err)
	}
	if err := adapter.ReconcilePoP(context.Background(), time.Now()); err != nil {
		t.Fatal(err)
	}
	accountKey, err := jose.GenerateJWK("EC", "P-256", jose.ES256,
		"sig", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	accountPublic := accountKey.Public()
	account := &acme.Account{
		Key: &accountPublic, Status: acme.StatusValid,
		ProvisionerID:   "acme/pop-reduction-test",
		ProvisionerName: "pop-reduction-test",
	}
	if err := adapter.CreateAccount(context.Background(), account); err != nil {
		t.Fatal(err)
	}
	key, err := mlkem.Generate(mlkem.MLKEM512)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Destroy()
	publicKey, err := key.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	spki, err := mlkem.MarshalSPKI(publicKey)
	if err != nil {
		t.Fatal(err)
	}
	for index := 0; index < 2; index++ {
		payload := []byte{byte(index)}
		proof, err := popkem.NewChallenge(publicKey, payload)
		if err != nil {
			t.Fatal(err)
		}
		expires := time.Now().Add(time.Hour)
		order := &acme.Order{
			AccountID:     account.ID,
			ProvisionerID: account.ProvisionerID,
			Status:        acme.StatusPending,
			ExpiresAt:     expires,
			Identifiers: []acme.Identifier{
				{Type: acme.DNS, Value: "example.test"},
				{Type: acme.PoP, Value: ""},
			},
			PoP: &acme.PoPOrderBinding{
				SubjectSPKI:     spki,
				Profile:         mlkem.MLKEM512,
				ProvisionerName: account.ProvisionerName,
				OrderPayload:    sha256.Sum256(payload),
			},
		}
		authorizations := []*acme.Authorization{
			{
				AccountID:  account.ID,
				Status:     acme.StatusPending,
				ExpiresAt:  expires,
				Identifier: order.Identifiers[0],
				Challenges: []*acme.Challenge{{
					AccountID: account.ID,
					Type:      acme.HTTP01,
					Status:    acme.StatusPending,
				}},
			},
			{
				AccountID:  account.ID,
				Status:     acme.StatusPending,
				ExpiresAt:  expires,
				Identifier: order.Identifiers[1],
				Challenges: []*acme.Challenge{{
					AccountID:           account.ID,
					Type:                acme.POP01,
					Status:              acme.StatusPending,
					Key:                 base64.RawURLEncoding.EncodeToString(spki),
					ChallengeCiphertext: base64.RawURLEncoding.EncodeToString(proof.Ciphertext),
				}},
			},
		}
		if err := adapter.CreatePoPOrder(context.Background(), order,
			authorizations, proof.Verifier); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := backend.Get([]byte("acme_pop_active"), []byte("1")); err != nil {
		t.Fatalf("second PoP slot was not reserved: %v", err)
	}
	if err := initialStore.Shutdown(); err != nil {
		t.Fatal(err)
	}
	cfg.ACMEPoP = &config.ACMEPoPConfig{
		MaxActiveOrders: 1, MaxActivePerAccount: 1,
		MaxStoredOrderBytes: 32 << 10,
		SweepBatchSize:      1, SweepIntervalSeconds: 30,
	}
	if _, err := New(cfg); err == nil ||
		!strings.Contains(err.Error(), "capacity reduction hides an active slot") {
		t.Fatalf("unsafe PoP capacity reduction was accepted: %v", err)
	}
	cfg.ACMEPoP.MaxActiveOrders = 2
	cfg.ACMEPoP.MaxActivePerAccount = 2
	instance, err := New(cfg)
	if err != nil {
		t.Fatalf("corrected PoP capacity did not restore the CA: %v", err)
	}
	t.Cleanup(func() { _ = instance.Stop() })
	if instance.pop == nil {
		t.Fatal("PoP did not recover with capacity covering active orders")
	}
	request := httptest.NewRequest(http.MethodPost, "https://localhost/sign",
		strings.NewReader("{}"))
	request = request.WithContext(instance.srv.BaseContext(nil))
	response := httptest.NewRecorder()
	instance.srv.Handler.ServeHTTP(response, request)
	if response.Code == http.StatusNotFound || response.Code >= 500 {
		t.Fatalf("classic sign route unavailable: %d", response.Code)
	}
}

func TestPoPStartsOnQualifiedAuthorityStores(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			cfg, err := authority.LoadConfiguration("testdata/ca.json")
			if err != nil {
				t.Fatal(err)
			}
			cfg.DB = &db.Config{
				Type: driver, DataSource: filepath.Join(t.TempDir(), "ca.db"),
			}
			cfg.ACMEPoP = &config.ACMEPoPConfig{
				MaxActiveOrders: 1, MaxActivePerAccount: 1,
				MaxStoredOrderBytes: 32 << 10,
				SweepBatchSize:      1, SweepIntervalSeconds: 30,
			}
			instance, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if instance.pop == nil {
				t.Fatal("qualified authority store did not start PoP")
			}
			if err := instance.Stop(); err != nil {
				t.Fatal(err)
			}
		})
	}
}
