// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/randutil"
	"github.com/smallstep/nosql"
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
	t.Cleanup(func() {
		if err := instance.Stop(); err != nil {
			t.Error(err)
		}
		select {
		case <-runDone:
		case <-time.After(5 * time.Second):
			t.Error("CA server did not terminate after Stop")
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
		response, err := client.Get("https://" + listener.Addr().String() + route)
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
	if err != nil {
		t.Fatalf("second CA should keep its classical capabilities: %v", err)
	}
	if second.pop != nil || instance.pop != beforeWorker {
		t.Fatal("second CA acquired PoP on the active database")
	}
	if second.renewer != nil {
		second.renewer.Stop()
	}
	second.auth.CloseForReload()
	checkRoute := func(method, route, body string) {
		t.Helper()
		req := httptest.NewRequest(method, "https://localhost"+route,
			strings.NewReader(body))
		req = req.WithContext(instance.srv.BaseContext(nil))
		response := httptest.NewRecorder()
		instance.srv.Handler.ServeHTTP(response, req)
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

func TestPoPCapacityReductionKeepsClassicCAAvailable(t *testing.T) {
	cfg, err := authority.LoadConfiguration("testdata/ca.json")
	if err != nil {
		t.Fatal(err)
	}
	cfg.DB = &db.Config{
		Type: "bbolt", DataSource: filepath.Join(t.TempDir(), "ca.db"),
	}
	cfg.AuthorityConfig.Provisioners = append(cfg.AuthorityConfig.Provisioners,
		&provisioner.ACME{Name: "pop-reduction-test", Type: "ACME"})
	initialStore, err := db.New(cfg.DB)
	if err != nil {
		t.Fatal(err)
	}
	roleStore, ok := initialStore.(*db.DB)
	if !ok {
		t.Fatal("authority DB does not expose durable role storage")
	}
	if err := ensureAuthorityRole(roleStore, cfg, &options{}); err != nil {
		t.Fatal(err)
	}
	backend, ok := initialStore.(nosql.DB)
	if !ok {
		t.Fatal("authority DB does not expose NoSQL storage")
	}
	adapter, err := acmeNoSQL.New(backend)
	if err != nil {
		t.Fatal(err)
	}
	if err := adapter.ConfigurePoP(2, 2, 32<<10); err != nil {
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
	order := struct {
		ID        string `json:"id"`
		AccountID string `json:"accountID"`
		PoP       any    `json:"pop"`
	}{ID: "high-order", AccountID: "account", PoP: map[string]any{
		"subjectSPKI":     spki,
		"profile":         mlkem.MLKEM512,
		"provisionerName": "pop-reduction-test",
		"orderPayload":    sha256.Sum256([]byte("high-order")),
	}}
	orderJSON, err := json.Marshal(order)
	if err != nil {
		t.Fatal(err)
	}
	if err := backend.Set([]byte("acme_orders"),
		[]byte("high-order"), orderJSON); err != nil {
		t.Fatal(err)
	}
	refJSON, err := json.Marshal(map[string]any{
		"version": 1, "orderID": "high-order",
		"challengeID": "challenge", "expiresAt": time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := backend.Set([]byte("acme_pop_active"), []byte("1"), refJSON); err != nil {
		t.Fatal(err)
	}
	if err := initialStore.Shutdown(); err != nil {
		t.Fatal(err)
	}
	cfg.ACMEPoP = &config.ACMEPoPConfig{
		MaxActiveOrders: 1, MaxActivePerAccount: 1,
		MaxStoredOrderBytes: 32 << 10,
		SweepBatchSize:      1, SweepIntervalSeconds: 30,
	}
	instance, err := New(cfg)
	if err != nil {
		t.Fatalf("PoP reduction disabled classic CA: %v", err)
	}
	t.Cleanup(func() { _ = instance.Stop() })
	if instance.pop != nil {
		t.Fatal("PoP became available despite hidden active order")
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
