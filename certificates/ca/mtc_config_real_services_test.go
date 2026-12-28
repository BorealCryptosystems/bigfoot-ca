// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"math"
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
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	mtcissuer "github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/issuer"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

func runConfiguredMTCServiceCaseWithMirrorHook(t *testing.T,
	prepare func(*testing.T, *config.Config),
	beforeStart func(*config.Config),
	inspect func(*testing.T, *CA, error, *config.Config, mtcOptions, []net.Listener),
	afterStop func(*testing.T, *config.Config, tls.Certificate, []byte),
	afterMirrorStop func(*testing.T, *config.Config, tls.Certificate, []byte, mtcMirrorRestart),
	mirrorFault ...func(http.Handler) http.Handler,
) {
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
	guardStore := internal.Runtime.Guard.(caTestGuard).store
	mirrorReplica := internal.Runtime.Mirror.(caTestMirror).replica
	var guardHandler, mirrorHandler http.Handler
	var err error
	if prepare == nil {
		guardHandler, err = transport.NewGuardHandler(guardStore, roles, limits)
	} else {
		guardHandler, err = transport.NewFencedGuardHandler(guardStore, roles, limits)
	}
	if err != nil {
		t.Fatal(err)
	}
	if prepare == nil {
		mirrorHandler, err = transport.NewMirrorHandler(mirrorReplica, roles, limits)
	} else {
		publicMirror, publicErr := transport.NewPublicMirrorDistribution(
			mirrorReplica, 64<<10, 2, time.Hour, "")
		if publicErr != nil {
			t.Fatal(publicErr)
		}
		mirrorHandler, err = transport.NewFencedMirrorHandler(
			mirrorReplica, roles, limits, publicMirror)
	}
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
	for _, wrap := range mirrorFault {
		mirrorHandler = wrap(mirrorHandler)
	}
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
	lifecycleTrust.MaxCRLBytes = 64 << 10
	lifecycleTrust.MaxCRLEntries = 8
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
	cfg.Address = mainListener.Addr().String()
	acmeListener, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer acmeListener.Close()
	_, acmePort, err := net.SplitHostPort(acmeListener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	acmeAddress := net.JoinHostPort("localhost", acmePort)
	cfg.ACMEAddress = acmeListener.Addr().String()
	cfg.ACMEPublicURL = "https://" + acmeAddress
	cfg.MTC = &config.MTCConfig{
		Laboratory: false, ProvisionerID: internal.ProvisionerID,
		CAID:         internal.Runtime.Trust.CAID,
		MirrorID:     internal.Runtime.Trust.MirrorID,
		LogNumber:    internal.Runtime.Trust.LogNumber,
		CAPublic:     internal.Runtime.Trust.CAPublic.Bytes(),
		MirrorPublic: internal.Runtime.Trust.MirrorPublic.Bytes(),
		SigningKey:   signingKey,
		ViewStore: &db.Config{
			Type:       "bbolt",
			DataSource: filepath.Join(dir, "ca-view.db"),
		},
		GuardURL: guardURL, MirrorURL: mirrorURL,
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
			StateStore: &db.Config{
				Type:       "bbolt",
				DataSource: filepath.Join(dir, "reader-state.db"),
			},
			AnchorStore: &db.Config{
				Type:       "bbolt",
				DataSource: filepath.Join(dir, "reader-anchor.db"),
			},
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
	configuredRoot, err := pemutil.ReadCertificate(cfg.Root[0])
	if err != nil {
		t.Fatal(err)
	}
	rootValue, err := pemutil.Read(filepath.Join(filepath.Dir(cfg.Root[0]),
		"root_ca_key"), pemutil.WithPassword([]byte("password")))
	if err != nil {
		t.Fatal(err)
	}
	configuredRootSigner, ok := rootValue.(crypto.Signer)
	if !ok {
		t.Fatal("configured root has no signer")
	}
	capability, err := certificate.EncodeMTCACapability(cfg.MTC.LogNumber,
		cfg.MTC.MaxEntries)
	if err != nil {
		t.Fatal(err)
	}
	prefixURL := "https://ca.example.test/mtc"
	prefixExtension, err := transport.EncodeC2SPPrefixURLs([]string{prefixURL})
	if err != nil {
		t.Fatal(err)
	}
	issuerName, err := certificate.IssuerName(cfg.MTC.CAID)
	if err != nil {
		t.Fatal(err)
	}
	certificateNow := time.Now().UTC()
	mtcCATemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(900),
		RawSubject:            issuerName,
		SubjectKeyId:          append([]byte(nil), cfg.MTC.CAID...),
		NotBefore:             certificateNow.Add(-time.Minute),
		NotAfter:              certificateNow.Add(30 * time.Minute),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtraExtensions: []pkix.Extension{
			{
				Id:       mtc.CertificationAuthoritySHA256OID(),
				Critical: true,
				Value:    capability,
			},
			{
				Id:    asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 64829, 2, 2},
				Value: prefixExtension,
			},
		},
	}
	caPublic, err := mldsa.NewPublicKey(mldsa.MLDSA44(), cfg.MTC.CAPublic)
	if err != nil {
		t.Fatal(err)
	}
	mtcCADER, err := x509.CreateCertificate(rand.Reader, mtcCATemplate,
		configuredRoot, caPublic, configuredRootSigner)
	if err != nil {
		t.Fatal(err)
	}
	configuredMTCCA, err := x509.ParseCertificate(mtcCADER)
	if err != nil || !hasPublicMTCCAExtension(configuredMTCCA, prefixURL) {
		t.Fatal("generated MTC CA does not advertise its public prefix")
	}
	if hasPublicMTCCAExtension(configuredMTCCA,
		"https://other.example.test/mtc") {
		t.Fatal("generated MTC CA accepted another public prefix")
	}
	cfg.MTC.CACertificatePath = filepath.Join(dir, "mtc-ca.crt")
	cfg.MTC.MaxCRLBytes = 64 << 10
	cfg.MTC.MaxCRLEntries = 8
	if err := os.WriteFile(cfg.MTC.CACertificatePath,
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: mtcCADER}),
		0644); err != nil {
		t.Fatal(err)
	}
	foreignRootDER, err := x509.CreateCertificate(rand.Reader, mtcCATemplate,
		root, caPublic, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	malformedTemplate := *mtcCATemplate
	malformedTemplate.ExtraExtensions = append([]pkix.Extension(nil),
		mtcCATemplate.ExtraExtensions...)
	malformedTemplate.ExtraExtensions[0].Value = []byte{0x30, 0}
	malformedDER, err := x509.CreateCertificate(rand.Reader,
		&malformedTemplate, configuredRoot, caPublic, configuredRootSigner)
	if err != nil {
		t.Fatal(err)
	}
	expiredTemplate := *mtcCATemplate
	expiredTemplate.NotBefore = certificateNow.Add(-2 * time.Hour)
	expiredTemplate.NotAfter = certificateNow.Add(-time.Hour)
	expiredDER, err := x509.CreateCertificate(rand.Reader,
		&expiredTemplate, configuredRoot, caPublic, configuredRootSigner)
	if err != nil {
		t.Fatal(err)
	}
	foreignPath := filepath.Join(dir, "foreign-root-mtc-ca.crt")
	malformedPath := filepath.Join(dir, "malformed-mtc-ca.crt")
	expiredPath := filepath.Join(dir, "expired-mtc-ca.crt")
	for path, der := range map[string][]byte{
		foreignPath:   foreignRootDER,
		malformedPath: malformedDER,
		expiredPath:   expiredDER,
	} {
		if err := os.WriteFile(path,
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
			0644); err != nil {
			t.Fatal(err)
		}
	}
	foreignCosigner, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	sameKeyRootTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(901),
		Subject:               pkix.Name{CommonName: "same-key root"},
		NotBefore:             certificateNow.Add(-time.Minute),
		NotAfter:              certificateNow.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	sameKeyRootDER, err := x509.CreateCertificate(rand.Reader,
		sameKeyRootTemplate, sameKeyRootTemplate, caPublic,
		internal.Runtime.Signer)
	if err != nil {
		t.Fatal(err)
	}
	sameKeyRoot, err := x509.ParseCertificate(sameKeyRootDER)
	if err != nil {
		t.Fatal(err)
	}
	sameKeyIssuerDER, err := x509.CreateCertificate(rand.Reader,
		mtcCATemplate, sameKeyRoot, caPublic, internal.Runtime.Signer)
	if err != nil {
		t.Fatal(err)
	}
	sameKeyIssuer, err := x509.ParseCertificate(sameKeyIssuerDER)
	if err != nil {
		t.Fatal(err)
	}
	sameKeyRoots := x509.NewCertPool()
	sameKeyRoots.AddCert(sameKeyRoot)
	pathCandidate := *sameKeyIssuer
	pathCandidate.UnhandledCriticalExtensions = nil
	if _, err := pathCandidate.Verify(x509.VerifyOptions{
		Roots:       sameKeyRoots,
		CurrentTime: certificateNow,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		t.Fatalf("same-key loader fixture lacks a valid PKIX path: %v", err)
	}
	sameKeyRootPath := filepath.Join(dir, "same-key-root.crt")
	sameKeyIssuerPath := filepath.Join(dir, "same-key-mtc-ca.crt")
	for path, der := range map[string][]byte{
		sameKeyRootPath:   sameKeyRootDER,
		sameKeyIssuerPath: sameKeyIssuerDER,
	} {
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{
			Type:  "CERTIFICATE",
			Bytes: der,
		}), 0644); err != nil {
			t.Fatal(err)
		}
	}
	publicSocket, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	publicAddress := publicSocket.Addr().String()
	if err := publicSocket.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(internal.Runtime.JournalPath); !os.IsNotExist(err) {
		t.Fatal("MTC journal exists before configured CA startup")
	}
	// The full server case owns these startup refusals. Inspectors exercise
	// their own boundary without repeating the same expensive setup checks.
	if inspect == nil {
		for _, check := range []struct {
			name   string
			change func(*config.Config)
			want   string
		}{
			{"wrong capacity", func(c *config.Config) {
				c.MTC.MaxEntries++
			}, "MTC CA certificate does not match"},
			{"wrong CA ID", func(c *config.Config) {
				c.MTC.CAID = append([]byte(nil), c.MTC.CAID...)
				c.MTC.CAID[len(c.MTC.CAID)-1] ^= 1
			}, "MTC authority identity"},
			{"wrong log number", func(c *config.Config) {
				c.MTC.LogNumber++
			}, "MTC CA certificate does not match"},
			{"wrong cosigner key", func(c *config.Config) {
				c.MTC.CAPublic = foreignCosigner.Public().(*mldsa.PublicKey).Bytes()
			}, "MTC CA signer"},
			{"same signer and cosigner key", func(c *config.Config) {
				c.Root = append(append([]string(nil), c.Root...), sameKeyRootPath)
				c.MTC.CACertificatePath = sameKeyIssuerPath
			}, "MTC cosigner key used in X.509 certificate path"},
			{"wrong root", func(c *config.Config) {
				c.MTC.CACertificatePath = foreignPath
			}, "MTC CA certificate does not match"},
			{"malformed capability", func(c *config.Config) {
				c.MTC.CACertificatePath = malformedPath
			}, "MTC CA certificate does not match"},
			{"expired certificate", func(c *config.Config) {
				c.MTC.CACertificatePath = expiredPath
			}, "MTC CA certificate does not match"},
			{"wrong public prefix", func(c *config.Config) {
				c.CRL = &config.CRLConfig{Enabled: true}
				c.MTC.Public = &config.MTCPublicDistributionConfig{
					PrefixURL:          "https://wrong.example.test/mtc",
					CRLURL:             "https://wrong.example.test/crl",
					Address:            publicAddress,
					ServerName:         "localhost",
					ServerCert:         distributionCert,
					ServerKey:          distributionKey,
					MaxResponseBytes:   64 << 10,
					MaxConcurrent:      2,
					MaxActiveLandmarks: 8,
					MaxCheckpointAge:   &provisioner.Duration{Duration: time.Minute},
					PromotionInterval:  &provisioner.Duration{Duration: time.Second},
					ReadHeaderTimeout:  &provisioner.Duration{Duration: time.Second},
					ReadTimeout:        &provisioner.Duration{Duration: 2 * time.Second},
					WriteTimeout:       &provisioner.Duration{Duration: 2 * time.Second},
					IdleTimeout:        &provisioner.Duration{Duration: 2 * time.Second},
				}
			}, "public MTC CA certificate lacks"},
		} {
			t.Run(check.name, func(t *testing.T) {
				invalid := *cfg
				invalidMTC := *cfg.MTC
				invalidMTC.ViewStore = &db.Config{
					Type:       "bbolt",
					DataSource: filepath.Join(dir, check.name+"-view.db"),
				}
				invalidLifecycle := *cfg.MTC.Lifecycle
				invalidLifecycle.StateStore = &db.Config{
					Type:       "bbolt",
					DataSource: filepath.Join(dir, check.name+"-state.db"),
				}
				invalidLifecycle.AnchorStore = &db.Config{
					Type:       "bbolt",
					DataSource: filepath.Join(dir, check.name+"-anchor.db"),
				}
				invalidMTC.Lifecycle = &invalidLifecycle
				invalid.MTC = &invalidMTC
				invalidDB := *cfg.DB
				invalidDB.DataSource = filepath.Join(dir, check.name+".db")
				invalid.DB = &invalidDB
				check.change(&invalid)
				rejected, err := New(&invalid, WithLocalStoreInitialization(true), WithTLSConfig(&tls.Config{
					MinVersion:   tls.VersionTLS13,
					Certificates: []tls.Certificate{serverIdentity},
				}))
				if err == nil {
					if rejected != nil {
						_ = rejected.Stop()
					}
					t.Fatal("CA started with an incompatible MTC issuer certificate")
				}
				if !strings.Contains(err.Error(), check.want) {
					t.Fatalf("CA refusal originated outside expected boundary: %v", err)
				}
				if check.name == "same signer and cosigner key" &&
					!errors.Is(err, certificate.ErrCertificate) {
					t.Fatalf("CA key-reuse refusal lost its certificate cause: %v", err)
				}
				if _, err := os.Stat(internal.Runtime.JournalPath); !os.IsNotExist(err) {
					t.Fatal("rejected CA opened the MTC journal")
				}
			})
		}
	}
	if prepare != nil {
		prepare(t, cfg)
	}
	if beforeStart != nil {
		beforeStart(cfg)
	}
	configPath := filepath.Join(dir, "ca.json")
	if err := cfg.Save(configPath); err != nil {
		t.Fatal(err)
	}
	loaded, err := config.LoadConfiguration(configPath)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := New(loaded, WithLocalStoreInitialization(!isSQLAuthorityStore(loaded.DB)), WithTLSConfig(&tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{serverIdentity},
	}))
	if inspect != nil {
		if ca != nil {
			t.Cleanup(func() {
				if err := ca.Stop(); err != nil {
					t.Error(err)
				}
			})
		}
		inspect(t, ca, err, loaded, internal,
			[]net.Listener{mainListener, acmeListener, listener})
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	localJournal, ok := ca.mtc.runtime.Journal.(*ledger.NoSQLJournal)
	if !ok {
		t.Fatal("configured journal does not use the selected NoSQL driver")
	}
	if prepare == nil {
		for _, maxRecords := range []int{0, -1, math.MaxInt} {
			if _, err := localJournal.MirrorRecords(0, 1, maxRecords); !errors.Is(err,
				checkpoint.ErrInvalid) {
				t.Fatalf("invalid local mirror batch %d accepted: %v", maxRecords, err)
			}
		}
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
	if prepare != nil {
		// A configured X.509 issuer is always returned with the ACME leaf.
		// Trust the issuer and root provisioned by the fixture independently
		// of the retrieved bundle. The lifecycle log retains direct-key trust.
		retrievalTrust := lifecycleTrust
		retrievalTrust.Mode = certificate.TrustPKIX
		retrievalTrust.Purpose = x509.ExtKeyUsageServerAuth
		retrievalTrust.DNSName = "127.0.0.1"
		retrievalTrust.CACertificateDER = mtcCADER
		retrievalTrust.Roots = x509.NewCertPool()
		retrievalTrust.Roots.AddCert(configuredRoot)
		retrievalTrust.MaxChainCertificates = 3
		retrievalTrust.MaxChainBytes = 256 << 10
		retrievalTrust.MaxNameWork = 10000
		retrievalTrust.MaxPolicyWork = 10000
		retrievalPolicy, err := transport.EncodeTrustPolicy(retrievalTrust, [][]byte{configuredRoot.Raw})
		if err != nil {
			t.Fatal(err)
		}
		exerciseRealMTCSQLACME(t, dir, ca, loaded, rootPath,
			acmeAddress, mainListener, acmeListener, serveResult,
			internal.Runtime.Trust, retrievalPolicy, root, serverIdentity)
		return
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
	conflictingAKI := &x509.Certificate{
		AuthorityKeyId: []byte{0xff},
	}
	var refusedID [32]byte
	refusedID[0] = 2
	if _, err := ca.mtc.runtime.Issuer.Submit(refusedID,
		conflictingAKI, spki); !errors.Is(err, mtcissuer.ErrInvalid) {
		t.Fatalf("MTC issuer accepted conflicting authority key ID: %v", err)
	}
	conflictingAKI.AuthorityKeyId = nil
	conflictingAKI.ExtraExtensions = []pkix.Extension{{
		Id: asn1.ObjectIdentifier{2, 5, 29, 35}, Value: []byte{0x30, 0},
	}}
	if _, err := ca.mtc.runtime.Issuer.Submit(refusedID,
		conflictingAKI, spki); !errors.Is(err, mtcissuer.ErrInvalid) {
		t.Fatalf("MTC issuer accepted overriding AKI extension: %v", err)
	}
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
	exerciseRealMTCLDP(t, ca, root, serverIdentity)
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
			t.Fatal("MTC lifecycle services did not become active")
		}
		time.Sleep(10 * time.Millisecond)
	}
	exerciseMTCRouteClients(t, mainListener, rootPath, loaded, configuredRoot, configuredMTCCA, ca.auth.GetDatabase().(*db.DB))
	client, err := NewACMEClient("https://"+acmeAddress+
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
	if !bytes.Equal(previousLeaf.AuthorityKeyId,
		configuredMTCCA.SubjectKeyId) {
		t.Fatal("issued MTC leaf lacks the configured CA key identifier")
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
			authorization := &acme.Authorization{
				AccountID:  accountID,
				Identifier: order.Identifiers[0],
				Status:     acme.StatusValid,
				ExpiresAt:  order.ExpiresAt,
			}
			if err := acmeDB.CreateAuthorization(context.Background(), authorization); err != nil {
				t.Fatal(err)
			}
			order.AuthorizationIDs = []string{authorization.ID}
			if err := acmeDB.CreateOrder(context.Background(), order); err != nil {
				t.Fatal(err)
			}
			finalizeURL := "https://" + acmeAddress +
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
	exerciseMTCClientLifecycleCLI(t, dir, ca, client, rootPath, challengeAddress,
		initialPolicy, standalone, oldPrivate)
	if err := ca.Stop(); err != nil {
		t.Fatal(err)
	}
	if err := <-mainResult; err != http.ErrServerClosed {
		t.Fatalf("MTC API listener did not stop: %v", err)
	}
	if err := <-acmeResult; err != http.ErrServerClosed {
		t.Fatalf("MTC ACME listener did not stop: %v", err)
	}
	if err := <-workerResult; err != nil {
		t.Fatalf("MTC supervised services did not stop: %v", err)
	}
	if err := <-serveResult; err != http.ErrServerClosed {
		t.Fatalf("private distribution did not stop with the CA: %v", err)
	}
	if afterStop != nil {
		afterStop(t, loaded, serverIdentity, standalone)
	}
	if afterMirrorStop != nil {
		fixture := stoppedMTCMirrorFixture(t, dir, mirrorServer, mirrorReplica, startService, roles, limits)
		afterMirrorStop(t, loaded, serverIdentity, standalone, fixture)
		cfg = loaded
	}
	checkMTCAuthorityUUIDRestart(t, loaded, serverIdentity)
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
	})); err == nil || !strings.Contains(err.Error(),
		"configured authority role or MTC identity differs from durable role") {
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
