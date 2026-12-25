//go:build !nopgx

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api/log"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	adminStore "github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
	"github.com/go-chi/chi/v5"
	gojose "github.com/go-jose/go-jose/v4"
	"github.com/smallstep/linkedca"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/sqltest"
)

type slhSQLHTTPAuthority struct {
	a              *authority.Authority
	server         *httptest.Server
	failureClasses chan string
}

func slhSQLRenewFailureClass(err error) string {
	if err == nil {
		return "none"
	}
	message := err.Error()
	for _, item := range []struct {
		fragment string
		class    string
	}{
		{"certificate thumbprint is unknown", "index_missing"},
		{"certificate does not match proof", "thumb_mismatch"},
		{"invalid SLH renewal certificate chain", "path_invalid"},
		{"invalid SLH renewal certificate", "certificate_invalid"},
		{"invalid SLH renewal subject key", "key_invalid"},
		{"invalid SLH renewal signature", "signature_invalid"},
		{"invalid SLH renewal claims", "claims_invalid"},
		{"invalid SLH renewal identity", "identity_invalid"},
		{"provisioner not found", "provisioner_missing"},
		{"certificate has been revoked", "revoked"},
		{"proof was already used", "replay"},
	} {
		if strings.Contains(message, item.fragment) {
			return item.class
		}
	}
	return "other"
}

func (instance *slhSQLHTTPAuthority) close() error {
	instance.server.Close()
	return instance.a.Shutdown()
}

func TestSLHProofV1PostgreSQLTwoHTTPAuthorities(t *testing.T) {
	dataSource := os.Getenv("BIGFOOT_TEST_SLH_POSTGRES_DSN")
	if dataSource == "" && os.Getenv("BIGFOOT_DISPOSABLE_PROOF_SQL") == "1" {
		t.Fatal("missing PostgreSQL proof runtime DSN")
	}
	if dataSource == "" {
		t.Skip("real PostgreSQL DSN is not configured")
	}
	if os.Getenv("BIGFOOT_DISPOSABLE_PROOF_SQL") != "1" {
		sqltest.CheckPostgreSQLProofRuntime(t, dataSource, false)
	}
	testSLHProofHTTPAuthorities(t, "postgresql", dataSource)
}

func TestSLHProofV1MySQLTwoHTTPAuthorities(t *testing.T) {
	dataSource := os.Getenv("BIGFOOT_SQL_TEST_MYSQL_RUNTIME_DSN")
	if os.Getenv("BIGFOOT_DISPOSABLE_PROOF_SQL") != "1" {
		t.Skip("disposable MySQL proof store is not configured")
	}
	if dataSource == "" {
		t.Fatal("missing MySQL proof runtime DSN")
	}
	ca, err := os.ReadFile(os.Getenv("BIGFOOT_SQL_TEST_MYSQL_TLS_CA_FILE"))
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(ca) {
		t.Fatal("missing MySQL fixture CA")
	}
	if err := sqltest.RegisterMySQLTLS("bigfoot-v01-verified", &tls.Config{
		RootCAs:    roots,
		ServerName: "localhost",
		MinVersion: tls.VersionTLS12,
	}); err != nil {
		t.Fatal("cannot register verified MySQL transport")
	}
	testSLHProofHTTPAuthorities(t, "mysql", dataSource)
}

func testSLHProofHTTPAuthorities(t *testing.T, engine, dataSource string) {
	t.Helper()
	if os.Getenv("BIGFOOT_DISPOSABLE_PROOF_SQL") == "1" {
		// The service runs in schema validation mode. Provision the three admin
		// tables on the disposable fixture before constructing either authority.
		func() {
			owner := os.Getenv("BIGFOOT_SQL_TEST_POSTGRES_DSN")
			if engine == "mysql" {
				owner = os.Getenv("BIGFOOT_SQL_TEST_MYSQL_DSN")
				sqltest.CheckMySQLProofRuntime(t, dataSource)
			}
			if owner == "" || owner == dataSource {
				t.Fatal("separate preparation role required")
			}
			setup, err := nosql.New(engine, owner)
			if err != nil {
				t.Fatal("opening isolated admin fixture failed")
			}
			defer func() {
				if err := setup.Close(); err != nil {
					t.Error("closing admin fixture")
				}
			}()
			for _, table := range adminStore.TableNames() {
				if err := setup.CreateTable(table); err != nil {
					t.Fatalf("preparing admin schema %s: %T", table, err)
				}
			}
			if engine == "postgresql" {
				sqltest.PreparePostgreSQLProofFixture(t, owner, dataSource)
			}
		}()
	}
	profile := slhdsa.Profiles()[0]
	limits := composite.DERLimits{
		MaxBytes:    config.MaxConfigurationFileSize,
		MaxDepth:    32,
		MaxElements: 10000,
	}
	now := time.Now().UTC()
	issuerKey, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	issuerDER, err := composite.CreateSLHCertificateFromIssuer(&x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "SLH issuer"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(48 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}, nil, issuerKey.PublicKey(), issuerKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	servicePublic, serviceKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serviceTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "ca.example.invalid"},
		DNSNames:              []string{"ca.example.invalid"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(48 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	serviceDER, err := x509.CreateCertificate(rand.Reader, serviceTemplate,
		serviceTemplate, servicePublic, serviceKey)
	if err != nil {
		t.Fatal(err)
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		t.Fatal(err)
	}
	password := []byte(base64.RawStdEncoding.EncodeToString(secret))
	clear(secret)
	defer clear(password)
	folder := t.TempDir()
	writeCertificate := func(name string, der []byte) string {
		t.Helper()
		path := filepath.Join(folder, name)
		encoded := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		if err := os.WriteFile(path, encoded, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	writeKey := func(name string, key any) string {
		t.Helper()
		block, err := pemutil.Serialize(key, pemutil.WithPassword(password))
		if err != nil || block.Type != "ENCRYPTED PRIVATE KEY" {
			t.Fatalf("key encryption: %v", err)
		}
		path := filepath.Join(folder, name)
		if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	issuerPath := writeCertificate("issuer.crt", issuerDER)
	issuerKeyPath := writeKey("issuer.key", issuerKey)
	servicePath := writeCertificate("service.crt", serviceDER)
	serviceKeyPath := writeKey("service.key", serviceKey)
	jwkPublic, jwkPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	provisionerName := randomSLHProofV1ID(t)
	authorityID := randomSLHProofV1ID(t)
	newConfiguration := func() *config.Config {
		return &config.Config{
			Root:             []string{issuerPath},
			IntermediateCert: issuerPath,
			IntermediateKey:  issuerKeyPath,
			Address:          "127.0.0.1:0",
			ACMEAddress:      "127.0.0.1:0",
			ACMEPublicURL:    "https://ca.example.invalid",
			DNSNames:         []string{"ca.example.invalid"},
			AuthorityConfig: &config.AuthConfig{
				X509Profile: profile.String(),
				AuthorityID: authorityID,
				EnableAdmin: true,
				Provisioners: provisioner.List{&provisioner.JWK{
					Type: "JWK",
					Name: provisionerName,
					Key: &jose.JSONWebKey{
						Key:       jwkPublic,
						KeyID:     provisionerName,
						Algorithm: string(jose.EdDSA),
						Use:       "sig",
					},
				}},
			},
			ServiceTLS: &config.ServiceTLSConfig{
				Cert: servicePath,
				Key:  serviceKeyPath,
				Root: servicePath,
			},
			DB: &db.Config{Type: engine, DataSource: dataSource},
		}
	}
	cfg := newConfiguration()
	cfg.Init()
	start := func() slhSQLHTTPAuthority {
		t.Helper()
		failureClasses := make(chan string, 4)
		loaded := newConfiguration()
		loaded.Init()
		a, err := authority.New(loaded, authority.WithPassword(password))
		if err != nil {
			class := "other"
			for _, fragment := range []string{"provisioner", "creating table", "authority table", "admin", "policy", "invalid", "incompatible", "role", "index", "database", "root", "initialize", "profile"} {
				if strings.Contains(err.Error(), fragment) {
					class = fragment
					break
				}
			}
			t.Fatalf("cannot start %s test authority (%T, %s)", engine, err, class)
		}
		if err := a.ConfigureSLHProofHTTP(); err != nil {
			_ = a.Shutdown()
			t.Fatal("cannot activate SLH proof on SQL test authority")
		}
		identity, err := a.GetTLSCertificate()
		if err != nil {
			_ = a.Shutdown()
			t.Fatal(err)
		}
		router := chi.NewRouter()
		router.Use(func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ctx := authority.NewContext(r.Context(), a)
				ctx = log.WithErrorLogger(ctx, func(_ http.ResponseWriter,
					request *http.Request, failure error,
				) {
					if request.URL.Path == "/renew" {
						select {
						case failureClasses <- slhSQLRenewFailureClass(failure):
						default:
						}
					}
				})
				next.ServeHTTP(w, r.WithContext(ctx))
			})
		})
		Route(router)
		server := httptest.NewUnstartedServer(router)
		server.TLS = &tls.Config{Certificates: []tls.Certificate{*identity}}
		server.StartTLS()
		return slhSQLHTTPAuthority{
			a: a, server: server, failureClasses: failureClasses,
		}
	}
	first := start()
	defer func() {
		if err := first.close(); err != nil {
			t.Error("cannot close first SQL test authority")
		}
	}()
	second := start()
	defer func() {
		if second.a != nil {
			if err := second.close(); err != nil {
				t.Error("cannot close second SQL test authority")
			}
		}
	}()
	serviceCertificate, err := x509.ParseCertificate(serviceDER)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(serviceCertificate)
	client := &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{
			RootCAs:    roots,
			ServerName: "ca.example.invalid",
		},
	}}
	defer client.CloseIdleConnections()
	post := func(endpoint string, body []byte, mediaType string) (int, error) {
		request, err := http.NewRequest(http.MethodPost, endpoint,
			bytes.NewReader(body))
		if err != nil {
			return 0, err
		}
		request.Header.Set("Content-Type", mediaType)
		response, err := client.Do(request)
		if err != nil {
			return 0, err
		}
		_, readErr := io.Copy(io.Discard, io.LimitReader(response.Body, 1<<20))
		closeErr := response.Body.Close()
		return response.StatusCode, errors.Join(readErr, closeErr)
	}
	provider, err := first.a.LoadProvisionerByName(provisionerName)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := gojose.NewSigner(gojose.SigningKey{
		Algorithm: gojose.EdDSA,
		Key:       jwkPrivate,
	}, new(gojose.SignerOptions).WithType("JWT").WithHeader("kid", provisionerName))
	if err != nil {
		t.Fatal(err)
	}
	subjectID := make([]byte, 16)
	if _, err := rand.Read(subjectID); err != nil {
		t.Fatal(err)
	}
	subjectName := hex.EncodeToString(subjectID) + ".example.invalid"
	clear(subjectID)
	tokenNow := time.Now().UTC()
	claims := jose.Claims{
		ID:        randomSLHProofV1ID(t),
		Issuer:    provisionerName,
		Subject:   subjectName,
		Audience:  []string{cfg.GetAudiences().Sign[0]},
		IssuedAt:  jose.NewNumericDate(tokenNow),
		NotBefore: jose.NewNumericDate(tokenNow.Add(-time.Second)),
		Expiry:    jose.NewNumericDate(tokenNow.Add(time.Minute)),
	}
	tokenPayload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	tokenObject, err := signer.Sign(tokenPayload)
	if err != nil {
		t.Fatal(err)
	}
	ott, err := tokenObject.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := composite.CreateSLHCertificateRequest(&x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: subjectName},
		DNSNames: []string{subjectName},
	}, leafKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE REQUEST",
		Bytes: csrDER,
	})
	signBody, err := json.Marshal(map[string]string{
		"csr": string(csrPEM),
		"ott": ott,
	})
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Post(first.server.URL+"/sign",
		"application/json", bytes.NewReader(signBody))
	if err != nil {
		t.Fatal(err)
	}
	signResult, readErr := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	closeErr := response.Body.Close()
	if readErr != nil || closeErr != nil || response.StatusCode != http.StatusCreated {
		t.Fatalf("initial sign status %d: %v %v", response.StatusCode,
			readErr, closeErr)
	}
	var signed struct {
		CRT string `json:"crt"`
	}
	if err := json.Unmarshal(signResult, &signed); err != nil {
		t.Fatal(err)
	}
	block, rest := pem.Decode([]byte(signed.CRT))
	if block == nil || len(rest) != 0 || block.Type != "CERTIFICATE" {
		t.Fatal("initial sign returned no certificate")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	thumbprint := sha256.Sum256(block.Bytes)
	for _, instance := range []slhSQLHTTPAuthority{first, second} {
		store, ok := instance.a.GetDatabase().(*db.DB)
		if !ok {
			t.Fatal("SQL authority has no certificate index")
		}
		record, err := store.GetSLHProofCertificateContext(context.Background(),
			thumbprint, cfg.EffectiveSLHProofPolicy().BodyBytes)
		if err != nil || record == nil || len(record.Chains) == 0 ||
			!bytes.Equal(record.LeafDER, block.Bytes) {
			t.Fatalf("signed leaf index mismatch: query_error=%t, record_missing=%t",
				err != nil, record == nil)
		}
	}
	proofInput := SLHProofV1ClientInput{
		AuthenticationLeafDER: block.Bytes,
		Signer:                leafKey,
		Issuer:                provider.GetID(),
		AuthorityID:           authorityID,
		Operation:             "renew",
		Method:                http.MethodPost,
		Route:                 "x509.renew",
		Parameters:            map[string]string{},
		Request:               json.RawMessage(`{}`),
		Policy:                cfg.EffectiveSLHProofPolicy(),
		DERLimits:             limits,
		Now:                   time.Now().UTC(),
	}
	proofBody, err := BuildSLHProofV1Envelope(proofInput)
	if err != nil {
		t.Fatal(err)
	}
	var statuses [2]int
	var failures [2]error
	var wait sync.WaitGroup
	for index, instance := range []slhSQLHTTPAuthority{first, second} {
		wait.Add(1)
		go func(index int, endpoint string) {
			defer wait.Done()
			statuses[index], failures[index] = post(endpoint+"/renew",
				proofBody, SLHProofV1MediaType)
		}(index, instance.server.URL)
	}
	wait.Wait()
	var failureClasses [2]string
	for index, instance := range []slhSQLHTTPAuthority{first, second} {
		select {
		case failureClasses[index] = <-instance.failureClasses:
		default:
			failureClasses[index] = "none"
		}
	}
	if failures[0] != nil || failures[1] != nil ||
		!((statuses[0] == http.StatusCreated &&
			statuses[1] == http.StatusUnauthorized) ||
			(statuses[1] == http.StatusCreated &&
				statuses[0] == http.StatusUnauthorized)) {
		t.Fatalf("two CA replay verdicts: %v/%v, %v/%v; classes %s/%s",
			statuses[0], failures[0], statuses[1], failures[1],
			failureClasses[0], failureClasses[1])
	}
	if err := second.close(); err != nil {
		t.Fatal("cannot close SQL test authority before restart")
	}
	second.a = nil
	second = start()
	if status, err := post(second.server.URL+"/renew", proofBody,
		SLHProofV1MediaType); err != nil || status != http.StatusUnauthorized {
		t.Fatalf("replay after restart: %d, %v", status, err)
	}
	proofInput.AuthorityID = randomSLHProofV1ID(t)
	proofInput.Now = time.Now().UTC()
	foreignBody, err := BuildSLHProofV1Envelope(proofInput)
	if err != nil {
		t.Fatal(err)
	}
	if status, err := post(second.server.URL+"/renew", foreignBody,
		SLHProofV1MediaType); err != nil || status != http.StatusUnauthorized {
		t.Fatalf("foreign authority audience: %d, %v", status, err)
	}
	admin := &linkedca.Admin{
		Subject:       leaf.Subject.CommonName,
		ProvisionerId: provider.GetID(),
		Type:          linkedca.Admin_ADMIN,
	}
	if err := first.a.StoreAdmin(context.Background(), admin, provider); err != nil {
		t.Fatal("cannot register administrator in shared database")
	}
	if err := second.a.ReloadAdminResources(context.Background()); err != nil {
		t.Fatal("cannot reload administrators from shared database")
	}
	adminInput := proofInput
	adminInput.AuthorityID = authorityID
	adminInput.Operation = "admin"
	adminInput.Method = http.MethodGet
	adminInput.Route = "admin:get:/admins"
	adminInput.Parameters = map[string]string{"query": ""}
	adminInput.Now = time.Now().UTC()
	adminTarget := authority.SLHProofV1AdminTarget{
		Method:     http.MethodGet,
		Route:      "admin:get:/admins",
		Parameters: map[string]string{"query": ""},
	}
	issueHandle := func() string {
		t.Helper()
		body, err := BuildSLHProofV1Envelope(adminInput)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := parseSLHProofV1Envelope(body,
			slhProofV1LimitsFromPolicy(adminInput.Policy))
		if err != nil {
			t.Fatal(err)
		}
		handle, _, err := first.a.IssueAdminSLHProofV1Handle(
			context.Background(), authority.SLHProofV1RenewRequest{
				Proof:            parsed.proof,
				PresentedLeafDER: parsed.certificate,
				IntermediatesDER: parsed.intermediates,
				Request:          parsed.request,
			})
		if err != nil || handle == "" {
			t.Fatalf("issue handle: %v", err)
		}
		return handle
	}
	handle := issueHandle()
	if actor, err := second.a.RedeemAdminSLHProofV1Handle(context.Background(),
		handle, adminTarget); err != nil || actor == nil || actor.GetId() != admin.GetId() {
		t.Fatalf("cross-instance handle redemption: %v", err)
	}
	if _, err := second.a.RedeemAdminSLHProofV1Handle(context.Background(),
		handle, adminTarget); err == nil {
		t.Fatal("cross-instance handle replay was accepted")
	}
	handle = issueHandle()
	if err := first.a.RemoveAdmin(context.Background(), admin.GetId()); err != nil {
		t.Fatal("cannot remove administrator from shared database")
	}
	if _, err := second.a.RedeemAdminSLHProofV1Handle(context.Background(),
		handle, adminTarget); err == nil {
		t.Fatal("removed administrative role remained valid")
	}
}
