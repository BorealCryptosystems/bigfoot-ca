// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package cautils

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmeapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/api"
	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/compositekem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/smallstep/nosql"
)

func TestACMEKEMCreateCertFlowRealServer(t *testing.T) {
	testKEMLifecycleServer(t, "", nil)
}

func TestACMEKEMBinary(t *testing.T) {
	cli := os.Getenv("BIGFOOT_CLI_BIN")
	if cli == "" {
		t.Skip("set BIGFOOT_CLI_BIN to exercise the compiled CLI")
	}
	testKEMLifecycleServer(t, cli, nil)
}

func testKEMLifecycleServer(t *testing.T, binary string, interruption *kemInterruption) {
	testKEMIssuerLifecycle(t, binary, interruption, 0)
}

func testKEMIssuerLifecycle(t *testing.T, binary string, interruption *kemInterruption, issuer composite.Profile) {
	testKEMWithHierarchy(t, binary, interruption, issuer, nil)
}

func testKEMWithHierarchy(t *testing.T, binary string, interruption *kemInterruption, issuer composite.Profile, hierarchy *mixedKEMHierarchy) {
	testKEMWithChallengeProbe(t, binary, interruption, issuer, hierarchy, nil)
}

type identityProbe func(*testing.T, string, []string, string, string)

func testKEMWithChallengeProbe(t *testing.T, binary string, interruption *kemInterruption, issuer composite.Profile, hierarchy *mixedKEMHierarchy, probe identityProbe) {
	dir := t.TempDir()
	cfg, err := config.LoadConfiguration("../../../certificates/ca/testdata/ca.json")
	if err != nil {
		t.Fatal(err)
	}
	secrets, err := filepath.Abs("../../../certificates/ca/testdata/secrets")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Root = []string{filepath.Join(secrets, "root_ca.crt")}
	cfg.IntermediateCert = filepath.Join(secrets, "intermediate_ca.crt")
	cfg.IntermediateKey = filepath.Join(secrets, "intermediate_ca_key")
	cfg.FederatedRoots = []string{filepath.Join(secrets, "federated_ca.crt")}
	cfg.CRL = &config.CRLConfig{
		Enabled:          true,
		GenerateOnRevoke: true,
		CacheDuration:    &provisioner.Duration{Duration: time.Hour},
	}
	profiles := []mlkem.Profile{mlkem.MLKEM512, mlkem.MLKEM768, mlkem.MLKEM1024}
	for _, p := range compositekem.Profiles() {
		if p.Available() {
			profiles = append(profiles, mlkem.Profile(p))
		}
	}
	var issuerOptions []authority.Option
	fullSimple := hierarchy != nil && os.Getenv("BIGFOOT_FULL_ISSUANCE") == "1" && hierarchy.root == "classic" && !strings.HasPrefix(hierarchy.issuer, "id-")
	if fullSimple && len(profiles) != 15 {
		t.Fatal("incomplete KEM inventory")
	}
	detailed := issuer != 0 || fullSimple
	if hierarchy != nil {
		if !fullSimple {
			profiles = []mlkem.Profile{mlkem.MLKEM768, mlkem.Profile(compositekem.MLKEM768X25519)}
		}
		switch hierarchy.issuer {
		case "RSA-3072", "ECDSA-P256", "Ed25519":
			issuerOptions = append(issuerOptions, classicalKEMIssuer(t, dir, hierarchy.issuer, cfg))
		default:
			selected, option := hierarchy.initialize(t, binary, dir)
			selected.CRL = cfg.CRL
			cfg = selected
			issuerOptions = append(issuerOptions, option)
		}
	}
	if issuer != 0 {
		if os.Getenv("BIGFOOT_FULL_ISSUANCE") != "1" {
			profiles = profiles[:3]
		} else if len(profiles) != 15 {
			t.Fatal("incomplete KEM inventory")
		}
		issuerOptions = append(issuerOptions, configureKEMCompositeIssuer(t, cfg, issuer, dir))
	}
	var allowed []string
	for _, p := range profiles {
		allowed = append(allowed, string(p))
	}
	cfg.AuthorityConfig.Provisioners = append(cfg.AuthorityConfig.Provisioners,
		&provisioner.ACME{Name: "pop-acme", Type: "ACME",
			KEMEnrollment: &provisioner.KEMEnrollment{AllowedMethods: []string{"acme-pop-01"}, DefaultMethod: "acme-pop-01", RequireCryptographicProof: true},
			KEMPolicy:     &provisioner.KEMPolicy{AllowedProfiles: allowed},
		})
	if probe != nil {
		cfg.AuthorityConfig.AuthorityID = "test-identity"
		prov := cfg.AuthorityConfig.Provisioners[len(cfg.AuthorityConfig.Provisioners)-1].(*provisioner.ACME)
		prov.SignaturePolicy = &provisioner.SignaturePolicy{AllowedProfiles: []string{"Ed25519", "ML-DSA-65", "SLH-DSA-SHA2-128f", "id-MLDSA65-ECDSA-P256-SHA512"}}
	}
	authorityDB, err := db.New(&db.Config{
		Type: "bbolt", DataSource: filepath.Join(dir, "authority.db"),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = authorityDB.Shutdown() })
	issuerOptions = append(issuerOptions, authority.WithDatabase(authorityDB))
	authorityInstance, err := authority.New(cfg, issuerOptions...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(authorityInstance.CloseForReload)
	if hierarchy != nil {
		if _, err := authorityInstance.GetTLSCertificate(); err != nil {
			t.Fatal(err)
		}
	}
	var store nosql.DB
	if probe != nil {
		store = authorityDB.(nosql.DB)
	} else {
		store, err = nosql.New("bbolt", filepath.Join(dir, "acme.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = store.Close() })
	}
	acmeDB, err := acmeNoSQL.New(store)
	if err != nil {
		t.Fatal(err)
	}
	roleTable := []byte("test_acme_authority_role")
	if err := store.CreateTable(roleTable); err != nil {
		t.Fatal(err)
	}
	if err := acmeDB.InitializeEmptyOrdersV3(context.Background(),
		acmeNoSQL.OrderV3Limits{}, roleTable, []byte("role"),
		[]byte("test")); err != nil {
		t.Fatal(err)
	}
	if err := acmeDB.ConfigurePoP(4, 4, 32<<10); err != nil {
		t.Fatal(err)
	}
	if err := acmeDB.ReconcilePoP(context.Background(), time.Now()); err != nil {
		t.Fatal(err)
	}
	base := authority.NewContext(context.Background(), authorityInstance)
	var serving acme.DB = acmeDB
	if interruption != nil {
		interruption.DB = acmeDB
		serving = interruption
	}
	base = acme.NewContext(base, serving, acme.NewClient(),
		acme.NewLinker("", "acme"), nil)
	router := chi.NewRouter()
	router.Get("/crl", api.CRL)
	router.Route("/acme", func(r chi.Router) { acmeapi.Route(r) })
	var proof kemLifecycleProof
	var rotation rotationInterruption
	var requests, unexpected atomic.Int64
	var reading atomic.Bool
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter,
		r *http.Request,
	) {
		requests.Add(1)
		rotation.observe(w, r, router)
		if detailed {
			proof.observe(w, r, router)
		}
		if interruption != nil {
			interruption.inspect(r, reading.Load())
		}
		if reading.Load() {
			route := strings.TrimPrefix(r.URL.Path, "/acme/pop-acme/")
			switch {
			case r.Method == "GET" && route == "directory", (r.Method == "HEAD" || r.Method == "GET") && route == "new-nonce":
			case r.Method == "POST" && strings.Count(route, "/") == 1 && (strings.HasPrefix(route, "order/") || strings.HasPrefix(route, "certificate/")):
			default:
				unexpected.Add(1)
			}
		}
		router.ServeHTTP(w, r)
	}))
	server.Config.BaseContext = func(net.Listener) context.Context { return base }
	server.StartTLS()
	t.Cleanup(server.Close)
	rootFile := filepath.Join(dir, "service-root.pem")
	root := pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: server.Certificate().Raw,
	})
	if err := os.WriteFile(rootFile, root, 0o600); err != nil {
		t.Fatal(err)
	}
	webroot := filepath.Join(dir, "www")
	if err := os.MkdirAll(webroot, 0o700); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	webServer := &http.Server{Handler: http.FileServer(http.Dir(webroot))}
	go func() { _ = webServer.Serve(listener) }()
	t.Cleanup(func() { _ = webServer.Close() })
	port := listener.Addr().(*net.TCPAddr).Port
	acme.InsecurePortHTTP01 = port
	t.Cleanup(func() { acme.InsecurePortHTTP01 = 0 })
	passwordFile := filepath.Join(dir, "password.txt")
	if err := os.WriteFile(passwordFile, []byte("test-only-password"),
		0o600); err != nil {
		t.Fatal(err)
	}
	accountPasswordFile := filepath.Join(dir, "account-password.txt")
	if err := os.WriteFile(accountPasswordFile,
		[]byte("test-only-account-password"), 0o600); err != nil {
		t.Fatal(err)
	}
	accountFile := filepath.Join(dir, "account.jwe")
	if binary != "" {
		t.Setenv("BIGFOOTPATH", dir)
		common := []string{"--acme", server.URL + "/acme/pop-acme/directory", "--root", rootFile, "--acme-account-file", accountFile, "--acme-account-password-file", accountPasswordFile}
		trusted := append(append([]string{}, common...), "--ca-root", cfg.Root[0], "--password-file", passwordFile)
		if probe != nil {
			probe(t, binary, trusted, dir, webroot)
			return
		}
		if interruption != nil {
			fixture := kemObservationFixture{
				binary: binary, dir: dir, webroot: webroot, directory: server.URL + "/acme/pop-acme/directory",
				account: accountFile, accountPassword: accountPasswordFile, tlsRoot: rootFile,
				trusted: trusted, store: store, gate: interruption, reading: &reading, unexpected: &unexpected,
			}
			fixture.exercise(t)
			return
		}
		for i, p := range profiles {
			t.Run(string(p), func(t *testing.T) {
				path := filepath.Join(dir, fmt.Sprint(i))
				cert, key := path+".crt", path+".key"
				run := func(sub string, opts []string, args ...string) {
					t.Helper()
					command := append([]string{"ca", sub}, opts...)
					command = append(command, args...)
					cmd := exec.CommandContext(t.Context(), binary, command...)
					out, err := cmd.CombinedOutput()
					if err != nil {
						t.Fatalf("CLI %s failed: %v %.340s", sub, err, out)
					}
					if sub == "revoke" && !bytes.Contains(out, []byte("CRL publication: serial present.")) {
						t.Fatal("no verified publication of the revoked serial")
					}
				}
				enroll := []string{"--kem-enrollment", "acme-pop-01", "--provisioner", "pop-acme", "--kty", string(p), "--webroot", webroot}
				var from, until time.Time
				if detailed {
					from = time.Now().UTC().Truncate(time.Second).Add(-15 * time.Second)
					until = from.Add(2 * time.Hour)
					enroll = append(enroll, "--not-before", from.Format(time.RFC3339), "--not-after", until.Format(time.RFC3339))
				}
				run("certificate", trusted, append(enroll, "127.0.0.1", cert, key)...)
				reading.Store(true)
				run("certificate", trusted, "--retrieve-order", "--order-file", cert+".order", "--provisioner", "pop-acme", "--kty", string(p), "127.0.0.1", cert+".copy", key)
				reading.Store(false)
				expected, err := os.ReadFile(cert)
				if err != nil {
					t.Fatal(err)
				}
				got, err := os.ReadFile(cert + ".copy")
				if err != nil || !bytes.Equal(got, expected) || unexpected.Load() != 0 {
					t.Fatal("unexpected recovery result")
				}
				if detailed && i == 0 {
					checkKEMLifecycleRefusals(t, binary, trusted, cert, key, rootFile, &requests)
				}
				run("renew", trusted, "--webroot", webroot, "--out", cert+".renew", cert, key)
				run("rekey", trusted, "--webroot", webroot, "--out-cert", cert+".rekey", "--out-key", key+".rekey", cert+".renew", key)
				run("revoke", common, "--cert", cert+".rekey", "--ca-root", cfg.Root[0], "--check-crl", "--ca-url", server.URL)
				chain, err := readKEMCertificateBundle(cert + ".rekey")
				if err != nil {
					t.Fatal(err)
				}
				if hierarchy != nil {
					verifyHierarchyLifecycle(t, cfg, cert, key, p)
				}
				if revoked, err := authorityDB.IsRevoked(chain[0].SerialNumber.String()); err != nil || !revoked {
					t.Fatal("revocation not recorded")
				}
				if detailed {
					proof.check(t, cfg, cert, key, p, acmeDB, from, until, issuer != 0)
					proof.checkLostResponse(t, binary, trusted, enroll, p, cert+".lost", key+".lost", acmeDB, &reading, &unexpected)
				}
				if issuer == 0 && hierarchy == nil && p == mlkem.MLKEM512 {
					checkMaintenanceCommands(t, binary, common, trusted, cert, key, &rotation)
				}
				if issuer == 0 && hierarchy == nil && !detailed {
					checkACMERevocationJSON(t, binary, common, cert, cfg.Root[0], server.URL)
				}
			})
		}
		return
	}
	for _, profile := range profiles {
		t.Run(string(profile), func(t *testing.T) {
			certFile := filepath.Join(dir, string(profile)+".crt")
			keyFile := filepath.Join(dir, string(profile)+".key")
			flags := flag.NewFlagSet("kem", flag.ContinueOnError)
			flags.String("acme", server.URL+"/acme/pop-acme/directory", "")
			flags.String("root", rootFile, "")
			flags.String("ca-root", cfg.Root[0], "")
			flags.String("order-file", certFile+".order", "")
			flags.String("password-file", passwordFile, "")
			flags.String("acme-account-file", accountFile, "")
			flags.String("acme-account-password-file", accountPasswordFile, "")
			flags.String("webroot", webroot, "")
			flags.String("kty", string(profile), "")
			flags.String("acme-account-algorithm", "", "")
			flags.String("kms", "", "")
			flags.String("token", "", "")
			flags.String("attestation-uri", "", "")
			flags.String("curve", "", "")
			flags.Int("size", 0, "")
			flags.Bool("offline", false, "")
			flags.Bool("no-password", false, "")
			flags.Bool("standalone", false, "")
			flags.String("set", "", "")
			flags.String("set-file", "", "")
			flags.String("not-before", "", "")
			flags.String("not-after", "", "")
			flags.String("ca-url", "", "")
			flags.String("provisioner", "", "")
			flags.String("http-listen", "", "")
			if err := flags.Parse([]string{
				"--acme", server.URL + "/acme/pop-acme/directory",
				"--root", rootFile, "--password-file", passwordFile,
				"--acme-account-file", accountFile,
				"--acme-account-password-file", accountPasswordFile,
				"--webroot", webroot, "127.0.0.1", certFile, keyFile,
			}); err != nil {
				t.Fatal(err)
			}
			ctx := cli.NewContext(cli.NewApp(), flags, nil)
			if profile == mlkem.MLKEM512 {
				original := []byte("existing test key")
				if err := os.WriteFile(keyFile, original, 0o600); err != nil {
					t.Fatal(err)
				}
				before := requests.Load()
				if err := ACMEKEMCreateCertFlow(ctx, profile,
					"pop-acme"); !errors.Is(err, os.ErrExist) {
					t.Fatalf("existing key did not stop CLI before ACME: %v", err)
				}
				if requests.Load() != before {
					t.Fatal("existing key triggered an ACME request")
				}
				stored, err := os.ReadFile(keyFile)
				if err != nil || !bytes.Equal(stored, original) {
					t.Fatalf("existing key changed before ACME: %v", err)
				}
				if err := os.Remove(keyFile); err != nil {
					t.Fatal(err)
				}
			}
			if err := ACMEKEMCreateCertFlow(ctx, profile, "pop-acme"); err != nil {
				t.Fatal(err)
			}
			readOnly := func(out, key, subject, prior, ref string) error {
				set := flag.NewFlagSet("recover", flag.ContinueOnError)
				for _, name := range []string{"acme", "provisioner", "ca-root", "root", "password-file", "acme-account-file", "acme-account-password-file", "kty", "order-file", "previous-certificate"} {
					set.String(name, "", "")
				}
				set.Bool("retrieve-order", false, "")
				if err := set.Parse([]string{"--retrieve-order", "--acme", server.URL + "/acme/pop-acme/directory", "--provisioner", "pop-acme", "--ca-root", cfg.Root[0], "--root", rootFile, "--password-file", passwordFile, "--acme-account-file", accountFile, "--acme-account-password-file", accountPasswordFile, "--kty", string(profile), "--order-file", ref, "--previous-certificate", prior, subject, out, key}); err != nil {
					return err
				}
				app := cli.NewApp()
				app.Writer = new(bytes.Buffer)
				return RetrieveKEMOrder(cli.NewContext(app, set, nil))
			}
			checkRead := func(cert, key, prior string) {
				t.Helper()
				reading.Store(true)
				defer reading.Store(false)
				out := cert + ".recovered"
				result := make(chan error, 2)
				for range 2 {
					go func() { result <- readOnly(out, key, "127.0.0.1", prior, cert+".order") }()
				}
				first, second := <-result, <-result
				if first != nil || second != nil {
					t.Fatalf("concurrent reads: %v, %v", first, second)
				}
				expected, err := os.ReadFile(cert)
				if err != nil {
					t.Fatal(err)
				}
				got, err := os.ReadFile(out)
				if err != nil || !bytes.Equal(got, expected) {
					t.Fatal("recovery differs from issuance")
				}
				if profile == mlkem.MLKEM512 {
					if err := readOnly(out+".wrong", key, "127.0.0.2", prior, cert+".order"); err == nil {
						t.Fatal("foreign identity accepted")
					}
					if _, err := os.Lstat(out + ".wrong"); !errors.Is(err, os.ErrNotExist) {
						t.Fatal("foreign certificate installed")
					}
				}
				if unexpected.Load() != 0 {
					t.Fatal("recovery attempted a non-read endpoint")
				}
			}
			checkRead(certFile, keyFile, "")
			parsed, err := pemutil.Read(keyFile,
				pemutil.WithPassword([]byte("test-only-password")))
			if err != nil {
				t.Fatal(err)
			}
			key, ok := parsed.(*mlkem.PrivateKey)
			if !ok || key.Profile() != profile {
				t.Fatalf("unexpected private key %T", parsed)
			}
			key.Destroy()
			certificates, err := pemutil.ReadCertificateBundle(certFile)
			if err != nil || len(certificates) < 2 {
				t.Fatal(err)
			}
			leaf := certificates[0]
			if leaf.KeyUsage != x509.KeyUsageKeyEncipherment {
				t.Fatal("ML-KEM leaf has incorrect key usage")
			}
			issuedKey, err := mlkem.ParseSPKI(leaf.RawSubjectPublicKeyInfo)
			if err != nil || issuedKey.Profile() != profile {
				t.Fatalf("issued ML-KEM key profile: %v", err)
			}
			roots := x509.NewCertPool()
			rootDER, err := os.ReadFile(filepath.Join(secrets, "root_ca.crt"))
			if err != nil || !roots.AppendCertsFromPEM(rootDER) {
				t.Fatal("failed to load CA root")
			}
			intermediates := x509.NewCertPool()
			for _, certificate := range certificates[1:] {
				intermediates.AddCert(certificate)
			}
			if _, err := leaf.Verify(x509.VerifyOptions{
				Roots: roots, Intermediates: intermediates,
			}); err != nil {
				t.Fatalf("issued ML-KEM chain is invalid: %v", err)
			}
			registered, err := acmeDB.GetCertificateBySerial(context.Background(),
				leaf.SerialNumber.String())
			if err != nil {
				t.Fatalf("initial PoP certificate not indexed: %v", err)
			}
			priorOrder, err := acmeDB.GetOrder(context.Background(), registered.OrderID)
			if err != nil {
				t.Fatalf("initial PoP order not indexed: %v", err)
			}
			if registered.AccountID != priorOrder.AccountID ||
				registered.OrderID != priorOrder.ID ||
				priorOrder.CertificateID != registered.ID ||
				priorOrder.Status != acme.StatusValid {
				t.Fatal("initial PoP certificate and ACME order are not linked")
			}
			checkACMEDERReaders(t, server.URL+"/acme/pop-acme/directory", accountFile,
				accountPasswordFile, certFile+".order", rootFile, server.Certificate(), certificates)
			lifecycleFlags := flag.NewFlagSet("kem-lifecycle", flag.ContinueOnError)
			lifecycleFlags.String("acme", "", "")
			lifecycleFlags.String("root", "", "")
			lifecycleFlags.String("ca-root", "", "")
			lifecycleFlags.String("acme-account-file", "", "")
			lifecycleFlags.String("acme-account-password-file", "", "")
			lifecycleFlags.String("password-file", "", "")
			lifecycleFlags.String("webroot", "", "")
			lifecycleFlags.String("http-listen", "", "")
			lifecycleFlags.String("kms", "", "")
			lifecycleFlags.String("token", "", "")
			lifecycleFlags.String("private-key", "", "")
			lifecycleFlags.Bool("offline", false, "")
			lifecycleFlags.Bool("daemon", false, "")
			lifecycleFlags.Bool("standalone", false, "")
			lifecycleFlags.Bool("force", false, "")
			if err := lifecycleFlags.Parse([]string{
				"--acme", server.URL + "/acme/pop-acme/directory",
				"--root", rootFile, "--ca-root", cfg.Root[0],
				"--acme-account-file", accountFile,
				"--acme-account-password-file", accountPasswordFile,
				"--password-file", passwordFile, "--webroot", webroot,
				certFile, keyFile,
			}); err != nil {
				t.Fatal(err)
			}
			lifecycle := cli.NewContext(cli.NewApp(), lifecycleFlags, nil)
			renewedCert := filepath.Join(dir, string(profile)+"-renew.crt")
			if err := KEMCertificateLifecycle(lifecycle, "renew", certFile,
				keyFile, renewedCert, ""); err != nil {
				t.Fatal(err)
			}
			checkRead(renewedCert, keyFile, certFile)
			renewed, err := pemutil.ReadCertificateBundle(renewedCert)
			if err != nil || len(renewed) < 2 ||
				renewed[0].SerialNumber.Cmp(leaf.SerialNumber) == 0 ||
				!bytes.Equal(renewed[0].RawSubjectPublicKeyInfo,
					leaf.RawSubjectPublicKeyInfo) {
				t.Fatalf("CLI ML-KEM renew changed the key or kept the serial: %v", err)
			}
			rekeyCert := filepath.Join(dir, string(profile)+"-rekey.crt")
			rekeyKey := filepath.Join(dir, string(profile)+"-rekey.key")
			if err := KEMCertificateLifecycle(lifecycle, "rekey", renewedCert,
				keyFile, rekeyCert, rekeyKey); err != nil {
				t.Fatal(err)
			}
			checkRead(rekeyCert, rekeyKey, renewedCert)
			rekeyed, err := pemutil.ReadCertificateBundle(rekeyCert)
			if err != nil || len(rekeyed) < 2 ||
				rekeyed[0].SerialNumber.Cmp(renewed[0].SerialNumber) == 0 ||
				bytes.Equal(rekeyed[0].RawSubjectPublicKeyInfo,
					leaf.RawSubjectPublicKeyInfo) {
				t.Fatalf("CLI ML-KEM rekey kept the key or serial: %v", err)
			}
			parsedRekey, err := pemutil.Read(rekeyKey,
				pemutil.WithPassword([]byte("test-only-password")))
			if err != nil {
				t.Fatal(err)
			}
			rekeyPrivate, ok := parsedRekey.(*mlkem.PrivateKey)
			if !ok {
				t.Fatalf("CLI rekey did not write ML-KEM key: %T", parsedRekey)
			}
			defer rekeyPrivate.Destroy()
			rekeyPublic, err := rekeyPrivate.PublicKey()
			if err != nil {
				t.Fatal(err)
			}
			rekeySPKI, err := mlkem.MarshalSPKI(rekeyPublic)
			if err != nil || !bytes.Equal(rekeySPKI,
				rekeyed[0].RawSubjectPublicKeyInfo) {
				t.Fatal("CLI rekey output key does not match certificate")
			}
			beforeRevoke := requests.Load()
			if err := KEMRevokeCertificate(lifecycle, rekeyCert,
				"wrong-serial", 0); err == nil || requests.Load() != beforeRevoke {
				t.Fatal("CLI revocation accepted wrong serial or sent a request")
			}
			if err := KEMRevokeCertificate(lifecycle, rekeyCert,
				rekeyed[0].SerialNumber.String(), 0); err != nil {
				t.Fatal(err)
			}
			revoked, err := authorityDB.IsRevoked(rekeyed[0].SerialNumber.String())
			if err != nil || !revoked {
				t.Fatalf("CLI account revocation is not durable: %v", err)
			}
		})
	}
}
