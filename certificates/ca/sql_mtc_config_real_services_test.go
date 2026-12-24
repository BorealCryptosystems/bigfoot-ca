// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
)

// These tests reuse the real Guard, Mirror, CA and CLI integration path with
// four independent databases of the same SQL driver. The databases and locked
// service principal must be prepared before the test starts.
func TestCAStartsMTCSQLFromConfigurationWithRealServices(t *testing.T) {
	for _, backend := range []struct {
		name   string
		prefix string
	}{
		{name: "postgresql", prefix: "BIGFOOT_MTC_SQL_TEST_POSTGRES_"},
		{name: "mysql", prefix: "BIGFOOT_MTC_SQL_TEST_MYSQL_"},
	} {
		t.Run(backend.name, func(t *testing.T) {
			if os.Getenv(backend.prefix+"INIT_DSN") == "" {
				t.Skip("isolated MTC SQL integration databases are not configured")
			}
			runCAStartsMTCFromConfigurationWithRealServices(t,
				func(t *testing.T, cfg *config.Config) {
					prepareRealMTCSQLConfig(t, cfg,
						backend.name, backend.prefix)
				})
		})
	}
}

func prepareRealMTCSQLConfig(t *testing.T, cfg *config.Config,
	backend, prefix string,
) {
	t.Helper()
	if cfg == nil || cfg.MTC == nil || cfg.MTC.Lifecycle == nil {
		t.Fatal("complete MTC configuration is unavailable")
	}
	required := func(suffix string) string {
		t.Helper()
		value := os.Getenv(prefix + suffix)
		if value == "" {
			t.Fatalf("missing MTC SQL integration configuration %s", suffix)
		}
		return value
	}
	configFor := func(dsn, database string) *db.Config {
		return &db.Config{
			Type: backend, DataSource: required(dsn),
			Database: required(database), SQLOperationTimeout: "15s",
		}
	}
	initializers := [4]*db.Config{
		configFor("INIT_DSN", "DATABASE"),
		configFor("VIEW_DSN", "VIEW_DATABASE"),
		configFor("STATE_DSN", "STATE_DATABASE"),
		configFor("ANCHOR_DSN", "ANCHOR_DATABASE"),
	}
	cfg.DB = configFor("RUNTIME_DSN", "DATABASE")
	cfg.MTC.ViewStore = configFor("VIEW_RUNTIME_DSN", "VIEW_DATABASE")
	cfg.MTC.Lifecycle.StateStore = configFor("STATE_RUNTIME_DSN", "STATE_DATABASE")
	cfg.MTC.Lifecycle.AnchorStore = configFor("ANCHOR_RUNTIME_DSN", "ANCHOR_DATABASE")
	if err := cfg.MTC.ValidateForDatabase(cfg.Address, cfg.DB); err != nil {
		t.Fatalf("MTC SQL integration configuration is invalid: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	var targets [4][sha256.Size]byte
	for index, initializer := range initializers {
		target, err := SQLAuthorityTargetDigest(ctx, initializer)
		if err != nil {
			t.Fatalf("inspect MTC SQL target %d: %v", index, err)
		}
		for _, previous := range targets[:index] {
			if previous == target {
				t.Fatal("MTC SQL restoration targets overlap")
			}
		}
		targets[index] = target
	}
	initPrincipal := required("INIT_PRINCIPAL")
	servicePrincipal := required("SERVICE_PRINCIPAL")
	for _, selected := range []struct {
		name  MTCLifecycleSQLStore
		index int
	}{
		{name: MTCLifecycleSQLState, index: 2},
		{name: MTCLifecycleSQLAnchor, index: 3},
	} {
		if err := InitializeEmptyMTCLifecycleSQLStore(ctx, cfg,
			selected.name, initializers[selected.index], initPrincipal,
			servicePrincipal, targets[selected.index]); err != nil {
			t.Fatalf("initialize MTC SQL %s: %v", selected.name, err)
		}
	}
	if err := InitializeEmptyMTCSQLView(ctx, cfg, initializers[1],
		initPrincipal, servicePrincipal, targets[1],
		[][sha256.Size]byte{targets[0], targets[2], targets[3]}); err != nil {
		t.Fatalf("initialize MTC SQL view: %v", err)
	}
	viewID, err := MTCSQLDomainID(ctx, cfg, "view", initializers[1])
	if err != nil {
		t.Fatalf("read MTC SQL view identity: %v", err)
	}
	stateID, err := MTCSQLDomainID(ctx, cfg,
		string(MTCLifecycleSQLState), initializers[2])
	if err != nil {
		t.Fatalf("read MTC SQL state identity: %v", err)
	}
	anchorID, err := MTCSQLDomainID(ctx, cfg,
		string(MTCLifecycleSQLAnchor), initializers[3])
	if err != nil {
		t.Fatalf("read MTC SQL anchor identity: %v", err)
	}
	if err := InitializeEmptySQLAuthority(ctx, cfg, initializers[0],
		initPrincipal, servicePrincipal, targets[0], MTCSQLDomainIDs{
			View: viewID, State: stateID, Anchor: anchorID,
		}); err != nil {
		t.Fatalf("initialize MTC SQL authority: %v", err)
	}
	activateRealSQLService(t, ctx, backend, initializers[0],
		initializers[:])
}

func exerciseRealMTCSQLACME(t *testing.T, dir string, ca *CA,
	loaded *config.Config, rootPath, acmeAddress string,
	mainListener, acmeListener net.Listener, distributionResult <-chan error,
	trust certificate.Trust, policy []byte, root *x509.Certificate,
	serverIdentity tls.Certificate,
) {
	t.Helper()
	cliPath := os.Getenv("BIGFOOT_MTC_CLI_BIN")
	if cliPath == "" {
		t.Fatal("BIGFOOT_MTC_CLI_BIN is required for SQL ACME qualification")
	}
	challengeAddress := prepareMTCChallengeListener(t, ca)
	workerResult := make(chan error, 1)
	go func() { workerResult <- ca.mtc.run(context.Background()) }()
	mainResult := make(chan error, 1)
	go func() { mainResult <- ca.srv.Serve(mainListener) }()
	acmeResult := make(chan error, 1)
	go func() { acmeResult <- ca.acmeSrv.Serve(acmeListener) }()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, enabled := ca.mtc.gate.MTCLifecycleProofPolicy(); enabled {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("SQL MTC lifecycle services did not become active")
		}
		time.Sleep(10 * time.Millisecond)
	}
	accountKey, err := newACMEAccountKey("ES256")
	if err != nil {
		t.Fatal(err)
	}
	accountJSON, err := json.Marshal(accountKey)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(accountJSON)
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader,
		&x509.CertificateRequest{
			Subject:     pkix.Name{CommonName: "127.0.0.1"},
			IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		}, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	accountPath := filepath.Join(dir, "sql-account.json")
	csrPath := filepath.Join(dir, "sql-request.der")
	policyPath := filepath.Join(dir, "sql-trust.json")
	receiptPath := filepath.Join(dir, "sql-order.json")
	outputPath := filepath.Join(dir, "sql-certificate.pem")
	for _, file := range []struct {
		path string
		data []byte
	}{
		{accountPath, accountJSON},
		{csrPath, csr},
		{policyPath, policy},
	} {
		if err := os.WriteFile(file.path, file.data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	directoryURL := "https://" + acmeAddress + "/acme/mtc-test/directory"
	commandCtx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	issue := exec.CommandContext(commandCtx, cliPath, "certificate", "issue-mtc",
		directoryURL, accountPath, csrPath, receiptPath,
		"--root", rootPath, "--http-listen", challengeAddress)
	issue.Env = append(os.Environ(), "BIGFOOTPATH="+filepath.Join(dir, "sql-cli-profile"))
	if output, err := issue.CombinedOutput(); err != nil {
		t.Fatalf("real SQL MTC ACME issuance: %v: %s", err, output)
	}
	receiptBytes, err := os.ReadFile(receiptPath)
	if err != nil {
		t.Fatal(err)
	}
	var receipt struct {
		DirectoryURL string `json:"directoryURL"`
		AccountURL   string `json:"accountURL"`
		OrderURL     string `json:"orderURL"`
	}
	if err := json.Unmarshal(receiptBytes, &receipt); err != nil ||
		receipt.DirectoryURL != directoryURL ||
		receipt.AccountURL == "" || receipt.OrderURL == "" {
		t.Fatalf("invalid SQL MTC ACME order receipt: %v", err)
	}
	acmeDB := acme.MustDatabaseFromContext(ca.srv.BaseContext(nil))
	var order *acme.Order
	deadline = time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		order, err = acmeDB.GetOrder(context.Background(), path.Base(receipt.OrderURL))
		if err != nil {
			t.Fatal(err)
		}
		if order.Status == acme.StatusValid {
			break
		}
		if order.Status == acme.StatusInvalid {
			t.Fatal("real SQL MTC ACME order became invalid")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if order == nil || order.Status != acme.StatusValid ||
		order.CertificateID == "" || order.MTC == nil {
		status := acme.Status("")
		if order != nil {
			status = order.Status
		}
		select {
		case workerErr := <-workerResult:
			t.Fatalf("real SQL MTC ACME order stopped at %s: worker=%v",
				status, workerErr)
		default:
			t.Fatalf("real SQL MTC ACME order stopped at %s", status)
		}
	}
	issued, err := acmeDB.GetCertificate(context.Background(), order.CertificateID)
	if err != nil || issued.Leaf == nil {
		t.Fatalf("real SQL MTC ACME certificate is unavailable: %v", err)
	}
	retrieve := exec.CommandContext(commandCtx, cliPath,
		"certificate", "retrieve-mtc", directoryURL, receipt.AccountURL,
		accountPath, receipt.OrderURL, outputPath,
		"--root", rootPath, "--trust-policy", policyPath)
	retrieve.Env = issue.Env
	if output, err := retrieve.CombinedOutput(); err != nil {
		t.Fatalf("real SQL MTC ACME recovery: %v: %s", err, output)
	}
	retrieved, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	properties, remainder := pem.Decode(retrieved)
	leaf, _ := pem.Decode(remainder)
	if properties == nil || properties.Type != "CERTIFICATE PROPERTIES" ||
		leaf == nil || !bytes.Equal(leaf.Bytes, issued.Leaf.Raw) {
		t.Fatal("real SQL MTC ACME recovery differs from persisted certificate")
	}
	trust.Now = time.Now().UTC()
	if _, err := certificate.VerifyStandalone(leaf.Bytes, trust); err != nil {
		t.Fatalf("real SQL MTC standalone proof: %v", err)
	}
	if _, err := ca.mtc.gate.validator.VerifyPrevious(context.Background(),
		leaf.Bytes); err != nil {
		t.Fatalf("real SQL MTC lifecycle trust: %v", err)
	}
	if _, err := ca.mtc.runtime.Landmark.Step(time.Now().UTC()); err != nil {
		t.Fatalf("real SQL MTC landmark: %v", err)
	}
	relative, err := ca.mtc.runtime.Issuer.CompleteLandmarkRelative(
		context.Background(), order.MTC.RequestID, time.Now().UTC())
	if err != nil {
		t.Fatalf("real SQL MTC landmark-relative completion: %v", err)
	}
	if _, err := ca.mtc.gate.validator.VerifyPrevious(context.Background(),
		relative); err != nil {
		t.Fatalf("real SQL MTC landmark-relative trust: %v", err)
	}
	accountClient, err := OpenACMEClientWithAccountKey(directoryURL,
		receipt.AccountURL, accountKey, WithRootFile(rootPath))
	if err != nil {
		t.Fatalf("resume SQL MTC ACME account: %v", err)
	}
	publicOrder, err := accountClient.FetchMTCOrder(receipt.OrderURL, 64<<10)
	if err != nil || publicOrder.CertificateURL == "" {
		t.Fatalf("read SQL MTC ACME certificate URL: %v", err)
	}
	standaloneBundle, err := accountClient.FetchMTCBundle(
		publicOrder.CertificateURL, 64<<10)
	if err != nil || !bytes.Equal(standaloneBundle.AnchorID, trust.CAID) ||
		len(standaloneBundle.AlternateURLs) != 1 ||
		standaloneBundle.AlternateError != nil {
		t.Fatalf("SQL MTC ACME standalone properties and alternate: %v", err)
	}
	relativeBundle, err := accountClient.FetchMTCBundle(
		standaloneBundle.AlternateURLs[0], 64<<10)
	if err != nil {
		t.Fatalf("SQL MTC ACME landmark-relative download: %v", err)
	}
	landmarkNumber, err := ca.mtc.runtime.Issuer.LandmarkNumberForRequest(
		order.MTC.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	expectedAnchor, err := certificate.LandmarkTrustAnchorID(trust.CAID,
		trust.LogNumber, landmarkNumber)
	if err != nil || !bytes.Equal(relativeBundle.AnchorID, expectedAnchor) {
		t.Fatalf("SQL MTC ACME relative trust anchor differs: %v", err)
	}
	_, relativePEM := pem.Decode(relativeBundle.PEM)
	relativeLeaf, _ := pem.Decode(relativePEM)
	if relativeLeaf == nil || !bytes.Equal(relativeLeaf.Bytes, relative) {
		t.Fatal("SQL MTC ACME relative DER differs from persisted issuance")
	}
	if match, err := ca.mtc.gate.MatchesCompletedRelative(context.Background(),
		order.MTC.RequestID, leaf.Bytes, relativeLeaf.Bytes); err != nil || !match {
		t.Fatalf("SQL historical alternate verification: %v %v", match, err)
	}
	testMTCApplicationTLS(t, leaf.Bytes, privateKey, trust)
	exerciseRealMTCLDP(t, ca, root, serverIdentity)
	serial := issued.Leaf.SerialNumber.String()
	if revoked, err := ca.auth.IsRevoked(serial); err != nil || revoked {
		t.Fatalf("retrieval or verification changed SQL revocation state: %v %v", revoked, err)
	}
	if err := accountClient.RevokeMTCCertificate(relativeLeaf.Bytes, nil); err != nil {
		t.Fatalf("SQL relative revocation: %v", err)
	}
	var problem *acme.Error
	err = accountClient.RevokeMTCCertificate(leaf.Bytes, nil)
	if !errors.As(err, &problem) || problem.Type != "urn:ietf:params:acme:error:alreadyRevoked" {
		t.Fatalf("SQL repeat with standalone: %v", err)
	}
	if err := ca.Stop(); err != nil {
		t.Fatal(err)
	}
	for name, result := range map[string]<-chan error{
		"API": mainResult, "ACME": acmeResult,
		"worker": workerResult, "distribution": distributionResult,
	} {
		got := <-result
		if name == "worker" {
			if got != nil {
				t.Fatalf("MTC worker did not stop cleanly: %v", got)
			}
		} else if got != http.ErrServerClosed {
			t.Fatalf("MTC %s listener did not stop cleanly: %v", name, got)
		}
	}
	reopened, err := New(loaded, WithTLSConfig(&tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{serverIdentity},
	}))
	if err != nil || reopened.mtc.gate.validator == nil {
		t.Fatalf("real SQL MTC lifecycle state did not reopen: %v", err)
	}
	if revoked, err := reopened.auth.IsRevoked(serial); err != nil || !revoked {
		t.Errorf("SQL revocation missing after reopening: %v %v", revoked, err)
	}
	if err := reopened.Stop(); err != nil {
		t.Fatal(err)
	}
}
