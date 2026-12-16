// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

func TestPublicMTCCAExtension(t *testing.T) {
	oid := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 64829, 2, 2}
	prefix := "https://ca.example.test/mtc"
	value, err := asn1.Marshal([]asn1.RawValue{{
		Class: 0, Tag: asn1.TagIA5String, Bytes: []byte(prefix),
	}})
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{
		Extensions: []pkix.Extension{{Id: oid, Critical: false, Value: value}},
	}
	if !hasPublicMTCCAExtension(cert, prefix) {
		t.Fatal("configured noncritical extension rejected")
	}
	cert.Extensions[0].Critical = true
	if hasPublicMTCCAExtension(cert, prefix) {
		t.Fatal("critical C2SP extension accepted")
	}
	cert.Extensions[0].Critical = false
	if hasPublicMTCCAExtension(cert, "https://other.example.test/mtc") {
		t.Fatal("wrong CA prefix accepted")
	}
	cert.Extensions[0].Id = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 64829, 2, 3}
	if hasPublicMTCCAExtension(cert, prefix) {
		t.Fatal("unrelated extension accepted")
	}
	cert.Extensions[0].Id = oid
	cert.Extensions[0].Value = []byte{5, 0}
	if hasPublicMTCCAExtension(cert, prefix) {
		t.Fatal("malformed C2SP extension accepted")
	}
}

func mtcTestTLSIdentity(t *testing.T, root *x509.Certificate,
	rootKey ed25519.PrivateKey, serial int64, usages []x509.ExtKeyUsage,
) tls.Certificate {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "MTC test service"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  usages,
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, root,
		public, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der, root.Raw},
		PrivateKey:  private, Leaf: leaf,
	}
}

func mtcTestRoot(t *testing.T) (*x509.Certificate, ed25519.PrivateKey) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "MTC test root"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageCertSign,
		IsCA:         true, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template,
		public, private)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return root, private
}

func writeMTCIdentity(t *testing.T, dir, name string,
	identity tls.Certificate,
) (string, string) {
	t.Helper()
	certificatePath := filepath.Join(dir, name+".crt")
	keyPath := filepath.Join(dir, name+".key")
	var encoded []byte
	for _, der := range identity.Certificate {
		encoded = append(encoded, pem.EncodeToMemory(&pem.Block{
			Type: "CERTIFICATE", Bytes: der,
		})...)
	}
	if err := os.WriteFile(certificatePath, encoded, 0600); err != nil {
		t.Fatal(err)
	}
	key, err := pemutil.Serialize(identity.PrivateKey,
		pemutil.WithPassword([]byte("password")))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(key), 0600); err != nil {
		t.Fatal(err)
	}
	return certificatePath, keyPath
}

func TestMTCNonLocalDistributionServerIdentity(t *testing.T) {
	service, _, _, _ := mtcLabFixture(t)
	config := &config.MTCDistributionConfig{
		Address:            "0.0.0.0:9443",
		ServerName:         "localhost",
		ServerCert:         service.ServerCert,
		ServerKey:          service.ServerKey,
		ClientRoot:         service.ClientRoot,
		ReaderCerts:        []string{service.GuardClientCert},
		MaxResponseBytes:   64 << 10,
		MaxConcurrent:      2,
		MaxActiveLandmarks: 8,
		ReadHeaderTimeout:  &provisioner.Duration{Duration: time.Second},
		ReadTimeout:        &provisioner.Duration{Duration: 2 * time.Second},
		WriteTimeout:       &provisioner.Duration{Duration: 2 * time.Second},
		IdleTimeout:        &provisioner.Duration{Duration: 2 * time.Second},
	}
	if _, err := loadMTCDistributionOptions(config, []byte("password")); err != nil {
		t.Fatalf("nonlocal distribution server identity rejected: %v", err)
	}
	config.ServerName = "wrong.example.test"
	if _, err := loadMTCDistributionOptions(config, []byte("password")); err == nil {
		t.Fatal("nonlocal distribution accepted a mismatched server certificate")
	}
}

func TestCAStartsMTCFromConfigurationWithRealServices(t *testing.T) {
	dir := t.TempDir()
	internal := mtcCAOptions(t, dir)
	root, rootKey := mtcTestRoot(t)
	serverIdentity := mtcTestTLSIdentity(t, root, rootKey, 2,
		[]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
	guardIdentity := mtcTestTLSIdentity(t, root, rootKey, 3,
		[]x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	mirrorIdentity := mtcTestTLSIdentity(t, root, rootKey, 4,
		[]x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	roles := transport.RoleFingerprints{
		Guard:  sha256.Sum256(guardIdentity.Certificate[0]),
		Mirror: sha256.Sum256(mirrorIdentity.Certificate[0]),
	}
	limits := transport.Limits{MaxBodyBytes: 256 << 10, MaxConcurrent: 2}
	guardHandler, err := transport.NewGuardHandler(
		internal.Runtime.Guard.(caTestGuard).store, roles, limits)
	if err != nil {
		t.Fatal(err)
	}
	mirrorHandler, err := transport.NewMirrorHandler(
		internal.Runtime.Mirror.(caTestMirror).replica, roles, limits)
	if err != nil {
		t.Fatal(err)
	}
	clientRoots := x509.NewCertPool()
	clientRoots.AddCert(root)
	startService := func(handler *httptest.Server) string {
		listener, err := net.Listen("tcp", "0.0.0.0:0")
		if err != nil {
			t.Fatal(err)
		}
		if err := handler.Listener.Close(); err != nil {
			t.Fatal(err)
		}
		handler.Listener = listener
		handler.TLS = &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{serverIdentity},
			ClientAuth:   tls.RequireAndVerifyClientCert,
			ClientCAs:    clientRoots,
		}
		handler.StartTLS()
		t.Cleanup(handler.Close)
		_, port, err := net.SplitHostPort(handler.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		return "https://" + net.JoinHostPort("localhost", port)
	}
	guardServer := httptest.NewUnstartedServer(guardHandler)
	guardURL := startService(guardServer)
	mirrorServer := httptest.NewUnstartedServer(mirrorHandler)
	mirrorURL := startService(mirrorServer)
	rootPath := filepath.Join(dir, "transport-root.crt")
	if err := os.WriteFile(rootPath, pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: root.Raw,
	}), 0600); err != nil {
		t.Fatal(err)
	}
	guardCert, guardKey := writeMTCIdentity(t, dir, "guard-client", guardIdentity)
	mirrorCert, mirrorKey := writeMTCIdentity(t, dir, "mirror-client", mirrorIdentity)
	distributionCert, distributionKey := writeMTCIdentity(t, dir,
		"distribution-server", serverIdentity)
	if _, err := loadMTCClientIdentity(guardCert, mirrorKey,
		[]byte("password")); err == nil {
		t.Fatal("mismatched MTC client certificate and key accepted")
	}
	plainDER, err := x509.MarshalPKCS8PrivateKey(guardIdentity.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	plainPath := filepath.Join(dir, "unencrypted-client.key")
	if err := os.WriteFile(plainPath, pem.EncodeToMemory(&pem.Block{
		Type: "PRIVATE KEY", Bytes: plainDER,
	}), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadMTCClientIdentity(guardCert, plainPath,
		[]byte("password")); err == nil {
		t.Fatal("unencrypted MTC client key accepted")
	}
	signingKey := filepath.Join(dir, "mtc-signing-key.pem")
	encodedSigner, err := pemutil.Serialize(internal.Runtime.Signer,
		pemutil.WithPassword([]byte("password")))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(signingKey,
		pem.EncodeToMemory(encodedSigner), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := mtcCATestConfig(t, dir)
	second := &provisioner.Duration{Duration: time.Second}
	lifecycleTrust := internal.Runtime.Trust
	lifecycleTrust.Now = time.Now().UTC()
	initialPolicy, err := transport.EncodeTrustPolicy(lifecycleTrust, nil)
	if err != nil {
		t.Fatal(err)
	}
	policyDigest := sha256.Sum256(initialPolicy)
	listener, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	_, distributionPort, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	distributionAddress := net.JoinHostPort("localhost", distributionPort)
	mainListener, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer mainListener.Close()
	_, mainPort, err := net.SplitHostPort(mainListener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	mainAddress := net.JoinHostPort("localhost", mainPort)
	cfg.Address = mainListener.Addr().String()
	cfg.MTC = &config.MTCConfig{
		Laboratory: false, ProvisionerID: internal.ProvisionerID,
		CAID:         internal.Runtime.Trust.CAID,
		MirrorID:     internal.Runtime.Trust.MirrorID,
		LogNumber:    internal.Runtime.Trust.LogNumber,
		CAPublic:     internal.Runtime.Trust.CAPublic.Bytes(),
		MirrorPublic: internal.Runtime.Trust.MirrorPublic.Bytes(),
		SigningKey:   signingKey,
		JournalPath:  internal.Runtime.JournalPath,
		ViewPath:     internal.Runtime.ViewPath,
		GuardURL:     guardURL, MirrorURL: mirrorURL,
		TransportRoot:   rootPath,
		GuardClientCert: guardCert, GuardClientKey: guardKey,
		MirrorClientCert: mirrorCert, MirrorClientKey: mirrorKey,
		MaxEntries: 8, MaxBatch: 2, MaxOutstanding: 2,
		CompletionPageSize: 2, CheckpointInterval: second,
		LandmarkCadence: second, LandmarkInterval: second,
		MaxLifetime:        &provisioner.Duration{Duration: time.Hour},
		CompletionInterval: second, TransportTimeout: second,
		TransportMaxRequestBytes:  256 << 10,
		TransportMaxResponseBytes: 256 << 10,
		Distribution: &config.MTCDistributionConfig{
			Address: listener.Addr().String(), ServerName: "localhost",
			ServerCert: distributionCert, ServerKey: distributionKey,
			ClientRoot: rootPath, ReaderCerts: []string{guardCert},
			MaxResponseBytes: 64 << 10, MaxConcurrent: 2,
			MaxActiveLandmarks: 8,
			ReadHeaderTimeout:  &provisioner.Duration{Duration: time.Second},
			ReadTimeout:        &provisioner.Duration{Duration: 2 * time.Second},
			WriteTimeout:       &provisioner.Duration{Duration: 2 * time.Second},
			IdleTimeout:        &provisioner.Duration{Duration: 2 * time.Second},
		},
		Lifecycle: &config.MTCLifecycleConfig{
			ClientCert: guardCert, ClientKey: guardKey,
			StatePath:    filepath.Join(dir, "reader-state.db"),
			AnchorPath:   filepath.Join(dir, "reader-anchor.db"),
			PolicyDigest: policyDigest[:], MaxPolicyBytes: 64 << 10,
			MaxCheckpointBytes: 64 << 10, MaxLandmarkBytes: 64 << 10,
			MaxActiveLandmarks: 8, MaxTileRequests: 32,
			MaxCheckpointAge: &provisioner.Duration{Duration: time.Hour},
			MaxFutureSkew:    &provisioner.Duration{Duration: time.Minute},
			MaxProofBytes:    64 << 10, MaxProofHeaderBytes: 16 << 10,
			MaxProofLifetime: &provisioner.Duration{Duration: 90 * time.Second},
			ProofClockSkew:   &provisioner.Duration{Duration: time.Second},
			MaxReplayRecords: 8,
		},
	}
	configPath := filepath.Join(dir, "ca.json")
	if err := cfg.Save(configPath); err != nil {
		t.Fatal(err)
	}
	loaded, err := config.LoadConfiguration(configPath)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := New(loaded, WithTLSConfig(&tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{serverIdentity},
	}))
	if err != nil {
		t.Fatal(err)
	}
	issuer, ok := acme.MTCOrderIssuerFromContext(ca.srv.BaseContext(nil))
	if !ok || issuer.ProvisionerID() != internal.ProvisionerID {
		t.Fatal("configured MTC issuer was not attached to ACME")
	}
	if ca.mtcDistributionSrv == nil ||
		ca.mtcDistributionSrv.TLSConfig.ClientAuth != tls.RequireAndVerifyClientCert {
		t.Fatal("private distribution listener was not configured for mTLS")
	}
	if ca.mtc.gate.validator == nil {
		t.Fatal("MTC lifecycle trust state was not initialized")
	}
	serveResult := make(chan error, 1)
	go func() { serveResult <- ca.mtcDistributionSrv.Serve(listener) }()
	reader := &http.Client{Timeout: 5 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS13, RootCAs: clientRoots,
			Certificates: []tls.Certificate{guardIdentity},
		}},
	}
	response, err := reader.Get("https://" + distributionAddress + "/1/checkpoint")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("private distribution served an unsigned checkpoint: %d", response.StatusCode)
	}
	distributionURL := "https://" + distributionAddress + "/1/checkpoint"
	withoutClientCert := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS13,
			RootCAs:    clientRoots,
		}},
	}
	if response, err := withoutClientCert.Get(distributionURL); err == nil {
		response.Body.Close()
		t.Fatal("nonlocal distribution accepted a client without a certificate")
	}
	unlistedClient := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{
			MinVersion:   tls.VersionTLS13,
			RootCAs:      clientRoots,
			Certificates: []tls.Certificate{mirrorIdentity},
		}},
	}
	response, err = unlistedClient.Get(distributionURL)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("nonlocal distribution accepted an unlisted reader: %d",
			response.StatusCode)
	}
	publicKey, oldPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	var issuanceID [32]byte
	issuanceID[0] = 1
	if _, err := ca.mtc.runtime.Issuer.Submit(issuanceID,
		&x509.Certificate{
			Subject:     pkix.Name{CommonName: "127.0.0.1"},
			IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
			NotBefore:   now.Add(-time.Minute), NotAfter: now.Add(30 * time.Minute),
			KeyUsage:    x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}, spki); err != nil {
		t.Fatalf("MTC lifecycle fixture issuance: %v", err)
	}
	if progressed, err := ca.mtc.runtime.Worker.Step(context.Background()); err != nil || !progressed {
		t.Fatalf("MTC lifecycle fixture checkpoint: %v, %v", progressed, err)
	}
	standalone, err := ca.mtc.runtime.Issuer.Complete(context.Background(),
		issuanceID, now)
	if err != nil {
		t.Fatalf("MTC lifecycle fixture completion: %v", err)
	}
	if _, err := ca.mtc.gate.validator.VerifyPrevious(context.Background(),
		standalone); err != nil {
		t.Fatalf("standalone lifecycle trust: %v", err)
	}
	altered := append([]byte(nil), standalone...)
	altered[len(altered)-1] ^= 1
	if _, err := ca.mtc.gate.validator.VerifyPrevious(context.Background(),
		altered); err == nil {
		t.Fatal("altered standalone MTC proof accepted")
	}
	if progressed, err := ca.mtc.runtime.Landmark.Step(now); err != nil || !progressed {
		t.Fatalf("MTC lifecycle landmark: %v, %v", progressed, err)
	}
	relative, err := ca.mtc.runtime.Issuer.CompleteLandmarkRelative(
		context.Background(), issuanceID, now)
	if err != nil {
		t.Fatalf("MTC lifecycle relative completion: %v", err)
	}
	if _, err := ca.mtc.gate.validator.VerifyPrevious(context.Background(),
		relative); err != nil {
		t.Fatalf("distributed relative lifecycle trust: %v", err)
	}
	workerResult := make(chan error, 1)
	go func() { workerResult <- ca.mtc.run(context.Background()) }()
	mainResult := make(chan error, 1)
	go func() { mainResult <- ca.srv.Serve(mainListener) }()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, enabled := ca.mtc.gate.MTCLifecycleProofPolicy(); enabled {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("MTC lifecycle services did not become active")
		}
		time.Sleep(10 * time.Millisecond)
	}
	client, err := NewACMEClient("https://"+mainAddress+
		"/acme/mtc-test/directory", nil, WithRootFile(rootPath))
	if err != nil {
		t.Fatalf("real MTC ACME account: %v", err)
	}
	if client.dir.Meta == nil || client.dir.Meta.BigfootMTCLifecycle == nil {
		t.Fatal("active MTC lifecycle capability was not advertised")
	}
	accountID, provisionerID, err := mtcACMEAccountRouteIdentity(client)
	if err != nil || provisionerID != internal.ProvisionerID {
		t.Fatalf("real ACME account route identity: %s, %s, %v",
			accountID, provisionerID, err)
	}
	acmeDB := acme.MustDatabaseFromContext(ca.srv.BaseContext(nil))
	previousLeaf, err := x509.ParseCertificate(standalone)
	if err != nil {
		t.Fatal(err)
	}
	serials := map[string]string{}
	for _, operation := range []string{"renew", "rekey"} {
		t.Run(operation, func(t *testing.T) {
			previous := standalone
			if operation == "rekey" {
				previous = relative
			}
			key := oldPrivate
			if operation == "rekey" {
				_, key, err = ed25519.GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
			}
			csrDER, err := x509.CreateCertificateRequest(rand.Reader,
				&x509.CertificateRequest{
					Subject:     pkix.Name{CommonName: "127.0.0.1"},
					IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
				}, key)
			if err != nil {
				t.Fatal(err)
			}
			csr, err := x509.ParseCertificateRequest(csrDER)
			if err != nil {
				t.Fatal(err)
			}
			created := time.Now().UTC()
			order := &acme.Order{
				AccountID:     accountID,
				ProvisionerID: internal.ProvisionerID,
				Identifiers: []acme.Identifier{{
					Type: acme.IP, Value: "127.0.0.1",
				}},
				Status:    acme.StatusReady,
				ExpiresAt: created.Add(time.Hour),
				NotBefore: created.Add(-time.Minute),
				NotAfter:  created.Add(time.Hour),
			}
			if err := acmeDB.CreateOrder(context.Background(), order); err != nil {
				t.Fatal(err)
			}
			finalizeURL := "https://" + mainAddress +
				"/acme/mtc-test/order/" + order.ID + "/finalize"
			wrongKey := oldPrivate
			if operation == "renew" {
				_, wrongKey, err = ed25519.GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
			}
			wrongDER, err := x509.CreateCertificateRequest(rand.Reader,
				&x509.CertificateRequest{
					Subject:     pkix.Name{CommonName: "127.0.0.1"},
					IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
				}, wrongKey)
			if err != nil {
				t.Fatal(err)
			}
			wrongCSR, err := x509.ParseCertificateRequest(wrongDER)
			if err != nil {
				t.Fatal(err)
			}
			if err := client.FinalizeMTCLifecycleOrderWithLifetime(finalizeURL,
				order.ID, operation, wrongCSR, previous, oldPrivate,
				internal.Runtime.Trust.CAID, 64<<10, 16<<10,
				60*time.Second); err == nil {
				t.Fatalf("MTC ACME %s accepted wrong CSR key", operation)
			}
			unmodified, err := acmeDB.GetOrder(context.Background(), order.ID)
			if err != nil || unmodified.Status != acme.StatusReady ||
				unmodified.MTCLifecycle != nil {
				t.Fatalf("invalid MTC %s changed the order: %v, %v",
					operation, unmodified, err)
			}
			if err := client.FinalizeMTCLifecycleOrder(finalizeURL,
				order.ID, operation, csr, previous, oldPrivate,
				internal.Runtime.Trust.CAID, 64<<10, 16<<10); err == nil {
				t.Fatalf("MTC ACME %s accepted proof above configured lifetime", operation)
			}
			unmodified, err = acmeDB.GetOrder(context.Background(), order.ID)
			if err != nil || unmodified.Status != acme.StatusReady ||
				unmodified.MTCLifecycle != nil {
				t.Fatalf("long MTC %s proof changed the order: %v, %v",
					operation, unmodified, err)
			}
			if err := client.FinalizeMTCLifecycleOrderWithLifetime(finalizeURL,
				order.ID, operation, csr, previous, oldPrivate,
				internal.Runtime.Trust.CAID, 64<<10, 16<<10,
				60*time.Second); err != nil {
				t.Fatalf("real MTC ACME %s: %v", operation, err)
			}
			stored, err := acmeDB.GetOrder(context.Background(), order.ID)
			if err != nil || stored.MTCLifecycle == nil ||
				stored.MTCLifecycle.Operation != operation ||
				(stored.Status != acme.StatusProcessing &&
					stored.Status != acme.StatusValid) {
				t.Fatalf("durable MTC lifecycle %s intent: %v, %v",
					operation, stored, err)
			}
			completionDeadline := time.Now().Add(10 * time.Second)
			for stored.Status != acme.StatusValid &&
				time.Now().Before(completionDeadline) {
				time.Sleep(20 * time.Millisecond)
				stored, err = acmeDB.GetOrder(context.Background(), order.ID)
				if err != nil {
					t.Fatal(err)
				}
			}
			if stored.Status != acme.StatusValid || stored.CertificateID == "" {
				t.Fatalf("MTC lifecycle %s did not complete: %v",
					operation, stored.Status)
			}
			issued, err := acmeDB.GetCertificate(context.Background(),
				stored.CertificateID)
			if err != nil || issued.Leaf == nil ||
				issued.Leaf.SerialNumber.Cmp(previousLeaf.SerialNumber) == 0 {
				t.Fatalf("MTC lifecycle %s certificate: %v, %v",
					operation, issued, err)
			}
			if _, err := ca.mtc.gate.VerifyMTCLifecyclePrevious(
				context.Background(), issued.Leaf.Raw); err != nil {
				t.Fatalf("MTC lifecycle %s result is not trusted: %v",
					operation, err)
			}
			testMTCApplicationTLS(t, issued.Leaf.Raw, key, lifecycleTrust)
			serials[operation] = issued.Leaf.SerialNumber.String()
		})
	}
	if serials["renew"] == serials["rekey"] {
		t.Fatal("renew and rekey reused an MTC serial")
	}
	exerciseMTCClientLifecycleCLI(t, dir, ca, client, rootPath,
		initialPolicy, standalone, oldPrivate)
	if err := ca.Stop(); err != nil {
		t.Fatal(err)
	}
	if err := <-mainResult; err != http.ErrServerClosed {
		t.Fatalf("main MTC ACME listener did not stop: %v", err)
	}
	if err := <-workerResult; err != nil {
		t.Fatalf("MTC supervised services did not stop: %v", err)
	}
	if err := <-serveResult; err != http.ErrServerClosed {
		t.Fatalf("private distribution did not stop with the CA: %v", err)
	}
	reopened, err := New(loaded, WithTLSConfig(&tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{serverIdentity},
	}))
	if err != nil || reopened.mtc.gate.validator == nil {
		t.Fatalf("durable MTC lifecycle trust state did not reopen: %v", err)
	}
	if err := reopened.Stop(); err != nil {
		t.Fatal(err)
	}
	wrongKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	cfg.MTC.CAPublic = wrongKey.Public().(*mldsa.PublicKey).Bytes()
	if err := cfg.Save(configPath); err != nil {
		t.Fatal(err)
	}
	wrongSigner, err := config.LoadConfiguration(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(wrongSigner, WithTLSConfig(&tls.Config{
		Certificates: []tls.Certificate{serverIdentity},
	})); err == nil || !strings.Contains(err.Error(), "MTC CA signer") {
		t.Fatalf("discordant MTC signer was not refused: %v", err)
	}
	cfg.MTC.CAPublic = internal.Runtime.Trust.CAPublic.Bytes()
	cfg.MTC.MirrorClientCert = guardCert
	cfg.MTC.MirrorClientKey = guardKey
	if err := cfg.Save(configPath); err != nil {
		t.Fatal(err)
	}
	sharedIdentity, err := config.LoadConfiguration(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(sharedIdentity, WithTLSConfig(&tls.Config{
		Certificates: []tls.Certificate{serverIdentity},
	})); err == nil || !strings.Contains(err.Error(), "identities must differ") {
		t.Fatalf("shared MTC mTLS identity was not refused: %v", err)
	}
	plainSigner := filepath.Join(dir, "unencrypted-signer.pem")
	if err := os.WriteFile(plainSigner, pem.EncodeToMemory(&pem.Block{
		Type: "PRIVATE KEY", Bytes: []byte{1},
	}), 0600); err != nil {
		t.Fatal(err)
	}
	cfg.MTC.MirrorClientCert = mirrorCert
	cfg.MTC.MirrorClientKey = mirrorKey
	cfg.MTC.SigningKey = plainSigner
	if err := cfg.Save(configPath); err != nil {
		t.Fatal(err)
	}
	plainKeyConfig, err := config.LoadConfiguration(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(plainKeyConfig, WithTLSConfig(&tls.Config{
		Certificates: []tls.Certificate{serverIdentity},
	})); err == nil || !strings.Contains(err.Error(), "signing key must be encrypted") {
		t.Fatalf("unencrypted MTC CA key was not refused: %v", err)
	}
}
