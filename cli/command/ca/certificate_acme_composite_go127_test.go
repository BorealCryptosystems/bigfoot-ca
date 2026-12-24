//go:build go1.27

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	gojose "github.com/go-jose/go-jose/v4"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite/localkey"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

// Keep the real CA's status and Location while losing its response body.
type truncatedOrderBody struct {
	http.ResponseWriter
}

func (w truncatedOrderBody) Write(b []byte) (int, error) {
	if len(b) > 0 {
		if _, err := w.ResponseWriter.Write(b[:1]); err != nil {
			return 0, err
		}
	}
	return len(b), nil
}

func TestACMECompositeMixedCLI(t *testing.T) {
	exerciseCompositeCLI(t, false)
}

func TestACMECompositeSubjectUnderEd25519CLI(t *testing.T) {
	exerciseCompositeCLI(t, true)
}

func exerciseCompositeCLI(t *testing.T, classic bool) {
	exerciseCLIWithOptions(t, classic, nil, nil, nil)
}

func exerciseCLIWithOptions(t *testing.T, classic bool,
	configure func(*config.Config),
	runAdditional func(*config.Config, func(string, ...string) error, string, string, *atomic.Int32),
	retirement func(*config.Config, []byte, string, string, string),
	issuerVariant ...string,
) {
	dir := t.TempDir()
	password := []byte(rand.Text())
	defer clear(password)
	write := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	writeCert := func(name string, der []byte) string {
		t.Helper()
		return write(name, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	const issuerProfile = composite.MLDSA44Ed25519
	const subjectProfile = composite.MLDSA65P256
	issuerName, _ := issuerProfile.Name()
	subjectName, _ := subjectProfile.Name()
	limits := composite.DERLimits{MaxBytes: composite.MaxTransportChainDERBytes, MaxDepth: 32, MaxElements: 10000}
	issuerKeyPath := filepath.Join(dir, "issuer.key")
	spki, err := localkey.CreateEncrypted(issuerKeyPath, issuerProfile, password)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := localkey.OpenEncrypted(issuerKeyPath, issuerProfile, spki, password)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "composite CA"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(48 * time.Hour),
		BasicConstraintsValid: true, IsCA: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	root, err := issuer.CreateCertificate(template, nil, issuer.PublicKey(), limits)
	if err != nil {
		t.Fatal(err)
	}
	expectedProfile := issuerProfile
	if classic {
		issuerName = "classic"
		expectedProfile = 0
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		root, err = x509.CreateCertificate(rand.Reader, template, template, pub, priv)
		if err != nil {
			t.Fatal(err)
		}
		block, err := pemutil.Serialize(priv, pemutil.WithPassword(password))
		if err != nil {
			t.Fatal(err)
		}
		issuerKeyPath = write("classic.key", pem.EncodeToMemory(block))
	}
	if len(issuerVariant) > 0 {
		if len(issuerVariant) != 1 || runAdditional == nil {
			t.Fatal("invalid extended issuer test")
		}
		switch name := issuerVariant[0]; name {
		case "Composite", "Ed25519":
		default:
			issuerName, root, issuerKeyPath = makeUsageIssuer(t, name, template, password, write)
		}
	}
	issuerPath := writeCert("issuer.crt", root)
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template.SerialNumber = big.NewInt(2)
	template.Subject = pkix.Name{CommonName: "localhost"}
	template.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)}
	template.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature
	service, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	protected, err := pemutil.Serialize(key, pemutil.WithPassword(password))
	if err != nil {
		t.Fatal(err)
	}
	servicePath := writeCert("service.crt", service)
	jwkPublic, jwkPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		Root: []string{issuerPath}, IntermediateCert: issuerPath, IntermediateKey: issuerKeyPath,
		Address: "127.0.0.1:0", ACMEAddress: "127.0.0.1:9001", ACMEPublicURL: "https://127.0.0.1:9001",
		DNSNames: []string{"127.0.0.1"},
		AuthorityConfig: &config.AuthConfig{
			X509Profile: issuerName,
			Provisioners: provisioner.List{&provisioner.ACME{
				Type: "ACME", Name: "test",
				SignaturePolicy: &provisioner.SignaturePolicy{AllowedProfiles: []string{subjectName}},
			}, &provisioner.JWK{
				Type: "JWK", Name: "native",
				Key:             &jose.JSONWebKey{Key: jwkPublic, KeyID: "native", Algorithm: string(jose.EdDSA), Use: "sig"},
				SignaturePolicy: &provisioner.SignaturePolicy{AllowedProfiles: []string{subjectName, "id-MLDSA65-RSA4096-PSS-SHA512"}},
			}},
		},
		ServiceTLS: &config.ServiceTLSConfig{Cert: servicePath, Key: write("service.key", pem.EncodeToMemory(protected)), Root: servicePath},
		DB:         &db.Config{Type: "bbolt", DataSource: filepath.Join(dir, "ca.db")},
	}
	if issuerName == "classic" || issuerName == "ML-DSA-44" {
		cfg.ServiceTLS = nil
		servicePath = issuerPath
	} else {
		cfg.AuthorityConfig.AuthorityID = "mixed-" + rand.Text()
		cfg.AuthorityConfig.SLHProof = &config.SLHProofOptions{Enabled: true}
		for _, p := range cfg.AuthorityConfig.Provisioners {
			var policy *provisioner.SignaturePolicy
			switch v := p.(type) {
			case *provisioner.JWK:
				policy = v.SignaturePolicy
			case *provisioner.ACME:
				policy = v.SignaturePolicy
			default:
				t.Fatal("unexpected provisioner")
			}
			policy.AllowedProfiles = append(policy.AllowedProfiles, "Ed25519", "SLH-DSA-SHA2-128f")
		}
	}
	if retirement != nil {
		retirement(cfg, password, dir, issuerPath, subjectName)
		return
	}
	if configure != nil {
		configure(cfg)
	}
	invoke := runCompositeCLI(t, buildCompositeCLI(t, dir), dir)
	monitor := newHybridObserver(t, "X25519MLKEM768", nil)
	var truncateOrder atomic.Bool
	var observedOrders atomic.Int32
	server, _, webroot := newSignedACMEServer(t, cfg, password, monitor.configure, func(s *httptest.Server) {
		next := s.Config.Handler
		s.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/acme/test/new-order" {
				observedOrders.Add(1)
				if truncateOrder.Load() {
					w = truncatedOrderBody{ResponseWriter: w}
				}
			}
			next.ServeHTTP(w, r)
		})
	})
	verifyHybridHealth(t, server, invoke, servicePath)
	if err := invoke("health", "--ca-url="+server.URL, "--root="+servicePath); err != nil {
		t.Fatal(err)
	}
	monitor.check(t, "/health")
	accountPath := filepath.Join(dir, "issuer-account.jwe")
	accountPass := write("issuer-account.pass", []byte(rand.Text()))
	run := func(action string, args ...string) error {
		return invoke(append([]string{action,
			"--acme=" + server.URL + "/acme/test/directory",
			"--acme-account-file=" + accountPath, "--acme-account-password-file=" + accountPass,
			"--root=" + servicePath, "--ca-root=" + issuerPath, "--webroot=" + webroot,
		}, args...)...)
	}
	if runAdditional != nil {
		runAdditional(cfg, run, dir, issuerPath, &observedOrders)
		return
	}
	certPath, keyPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err := run("certificate", "--password-file="+write("pass", password), "--kty="+subjectName,
		"127.0.0.1", certPath, keyPath); err != nil {
		t.Fatal(err)
	}
	verify := func(path string) *composite.Certificate {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		block, _ := pem.Decode(data)
		if block == nil {
			t.Fatal("missing certificate")
		}
		leaf, err := composite.ParseCompositeSubject(block.Bytes, limits)
		if err != nil || leaf.Profile() != expectedProfile || leaf.SubjectPublicKey().Profile() != subjectProfile ||
			composite.CheckMixedIssuer(block.Bytes, root, limits) != nil || !classic && leaf.VerifySignature(issuer.PublicKey()) != nil {
			t.Fatalf("wrong mixed certificate or signature: %v", err)
		}
		return leaf
	}
	monitor.check(t, "/acme/test/directory")
	credential := checkSignedOrderFiles(t, server.URL, accountPath, certPath+".order")
	beforeRecovery := observedOrders.Load()
	if err := invoke("acme", "order", "retrieve", "--acme="+server.URL+"/acme/test/directory", "--acme-account-file="+accountPath,
		"--acme-account-password-file="+accountPass, "--root="+servicePath, "--ca-root="+issuerPath,
		"--order-file="+certPath+".order", "--kty="+subjectName, "--password-file="+filepath.Join(dir, "pass"), "127.0.0.1", certPath+".recovered", keyPath); err != nil {
		t.Fatal(err)
	}
	original, readErr := os.ReadFile(certPath)
	recovered, recoveryErr := os.ReadFile(certPath + ".recovered")
	if readErr != nil || recoveryErr != nil || !bytes.Equal(original, recovered) || observedOrders.Load() != beforeRecovery {
		t.Fatal("recovery changed the issued chain or created an order")
	}
	leaf := verify(certPath)
	public, err := composite.MarshalSubjectPublicKeyInfo(leaf.SubjectPublicKey(), limits)
	if err != nil {
		t.Fatal(err)
	}
	local, err := localkey.OpenEncrypted(keyPath, subjectProfile, public, password)
	if err != nil {
		t.Fatal(err)
	}
	request, err := local.CreateCertificateRequest(&x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "127.0.0.1"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
	}, limits)
	if err != nil {
		t.Fatal(err)
	}
	requestPath := write("external.csr", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: request}))
	signedPath := filepath.Join(dir, "new.pem")
	signedRef := filepath.Join(dir, "external.order")
	if err := run("sign", "--order-file="+signedRef, requestPath, signedPath); err != nil {
		t.Fatal(err)
	}
	reused := checkSignedOrderFiles(t, server.URL, accountPath, signedRef)
	if !bytes.Equal(credential, reused) {
		t.Fatal("ca sign replaced the ACME credential")
	}
	beforeRecovery = observedOrders.Load()
	for _, mode := range [][]string{{"certificate", "--retrieve-order"}, {"acme", "order", "retrieve"}} {
		for _, material := range []string{keyPath, requestPath} {
			args := append(slices.Clone(mode), "--acme="+server.URL+"/acme/test/directory",
				"--acme-account-file="+accountPath, "--acme-account-password-file="+accountPass,
				"--root="+servicePath, "--ca-root="+issuerPath, "--order-file="+signedRef)
			if material == keyPath {
				args = append(args, "--password-file="+filepath.Join(dir, "pass"))
			}
			for _, explicit := range []bool{false, true} {
				options := slices.Clone(args)
				if explicit {
					options = append(options, "--kty="+subjectName)
				}
				dest := filepath.Join(t.TempDir(), "recovered.pem")
				if err := invoke(append(options, "127.0.0.1", dest, material)...); err != nil {
					t.Fatal(err)
				}
				original, err := os.ReadFile(signedPath)
				actual, readErr := os.ReadFile(dest)
				if err != nil || readErr != nil || !bytes.Equal(original, actual) || observedOrders.Load() != beforeRecovery {
					t.Fatal("composite recovery changed chain or submitted an order")
				}
			}
		}
	}
	signed := verify(signedPath)
	if !bytes.Equal(leaf.SubjectPublicKey().Bytes(), signed.SubjectPublicKey().Bytes()) ||
		bytes.Equal(leaf.SerialDER(), signed.SerialDER()) {
		t.Fatal("incorrect key or serial in CA sign response")
	}
	if err := run("sign", requestPath, signedPath); err == nil {
		t.Fatal("existing output overwritten")
	}
	t.Run("lost-order-response", func(t *testing.T) {
		before := observedOrders.Load()
		truncateOrder.Store(true)
		defer truncateOrder.Store(false)
		target := filepath.Join(dir, "lost.pem")
		if err := run("sign", requestPath, target); err == nil {
			t.Fatal("truncated order response accepted")
		}
		if observedOrders.Load() != before+1 {
			t.Fatal("newOrder was not sent exactly once")
		}
		if _, err := os.Lstat(target); !os.IsNotExist(err) {
			t.Fatal("certificate installed without a validated order")
		}
		if !bytes.Equal(credential, checkSignedOrderFiles(t, server.URL, accountPath, target+".order")) {
			t.Fatal("lost order response replaced the ACME credential")
		}
	})
	t.Run("native-sign-renew-rekey", func(t *testing.T) {
		signer, err := gojose.NewSigner(gojose.SigningKey{
			Algorithm: gojose.EdDSA, Key: jwkPrivate,
		}, new(gojose.SignerOptions).WithType("JWT").WithHeader("kid", "native"))
		if err != nil {
			t.Fatal(err)
		}
		oneTimeToken := func() string {
			t.Helper()
			now := time.Now().UTC()
			claims := jose.Claims{
				ID: rand.Text(), Issuer: "native", Subject: "127.0.0.1",
				Audience: []string{cfg.GetAudiences().Sign[0]},
				IssuedAt: jose.NewNumericDate(now), NotBefore: jose.NewNumericDate(now.Add(-time.Second)),
				Expiry: jose.NewNumericDate(now.Add(time.Minute)),
			}
			payload, err := json.Marshal(claims)
			if err != nil {
				t.Fatal(err)
			}
			signed, err := signer.Sign(payload)
			if err != nil {
				t.Fatal(err)
			}
			token, err := signed.CompactSerialize()
			if err != nil {
				t.Fatal(err)
			}
			return token
		}
		native := func(action string, args ...string) error {
			return invoke(append([]string{action, "--ca-url=" + server.URL,
				"--root=" + servicePath, "--ca-root=" + issuerPath, "--password-file=" + filepath.Join(dir, "pass"),
			}, args...)...)
		}
		if !classic {
			for _, subject := range []string{"Ed25519", "SLH-DSA-SHA2-128f"} {
				t.Run("mixed-"+subject, func(t *testing.T) {
					args := []string{"--kty=" + subject}
					if subject == "Ed25519" {
						args = []string{"--kty=OKP", "--curve=Ed25519"}
					}
					for _, method := range []string{"acme", "jwk"} {
						t.Run(method, func(t *testing.T) {
							path := filepath.Join(dir, subject+"-"+method)
							certPath, keyPath := path+".pem", path+".key"
							passwordPath := filepath.Join(dir, "pass")
							options := append([]string{}, args...)
							issue := native
							if method == "acme" {
								issue = run
								options = append(options, "--password-file="+passwordPath)
							} else {
								options = append(options, "--token="+oneTimeToken())
							}
							options = append(options, "127.0.0.1", certPath, keyPath)
							if err := issue("certificate", options...); err != nil {
								t.Fatal(err)
							}
							data, err := os.ReadFile(certPath)
							if err != nil {
								t.Fatal(err)
							}
							block, _ := pem.Decode(data)
							if block == nil || composite.CheckMixedIssuer(block.Bytes, root, limits) != nil {
								t.Fatal("invalid mixed issuer")
							}
							cert, err := composite.ParseMixedCertificate(block.Bytes, limits)
							if err != nil {
								t.Fatal(err)
							}
							actual, err := provisioner.SignatureSubjectName(cert.PublicKey)
							if err != nil || actual != subject {
								t.Fatal("mixed subject mismatch")
							}
							if method == "jwk" {
								exerciseNativeMixedLifecycle(t, server.URL, servicePath, issuerPath, certPath, keyPath, passwordPath, cfg.AuthorityConfig.AuthorityID, cfg.AuthorityConfig.Provisioners[1].GetID())
							}
						})
					}
				})
			}
		}
		target := filepath.Join(dir, "native.pem")
		if err := native("sign", "--token="+oneTimeToken(), requestPath, target); err != nil {
			t.Fatal(err)
		}
		monitor.check(t, "/sign")
		nativeLeaf := verify(target)
		renewed := filepath.Join(dir, "renewed.pem")
		if err := native("renew", "--out="+renewed, target, keyPath); err != nil {
			t.Fatal(err)
		}
		monitor.check(t, "/renew")
		renewedLeaf := verify(renewed)
		if bytes.Equal(renewedLeaf.SerialDER(), nativeLeaf.SerialDER()) ||
			!bytes.Equal(renewedLeaf.SubjectPublicKey().Bytes(), nativeLeaf.SubjectPublicKey().Bytes()) {
			t.Fatal("renewal reused serial or changed public key")
		}
		const rsaProfile = composite.MLDSA65RSA4096PSS
		rsaName, _ := rsaProfile.Name()
		rsaCertPath, rsaKeyPath := filepath.Join(dir, "rsa.pem"), filepath.Join(dir, "rsa.key")
		if err := native("certificate", "--kty="+rsaName, "--token="+oneTimeToken(), "127.0.0.1", rsaCertPath, rsaKeyPath); err != nil {
			t.Fatal(err)
		}
		nextCert, nextKey := filepath.Join(dir, "next.pem"), filepath.Join(dir, "next.key")
		if err := native("rekey", "--force", "--out-cert="+rsaCertPath, "--out-key="+nextKey, rsaCertPath, rsaKeyPath); err == nil {
			t.Fatal("rekey overwrote an existing identity")
		}
		if _, err := os.Lstat(nextKey); !os.IsNotExist(err) {
			t.Fatal("created a key before rejecting a collision")
		}
		if err := native("rekey", "--out-cert="+nextCert, "--out-key="+nextKey, rsaCertPath, rsaKeyPath); err != nil {
			t.Fatal(err)
		}
		load := func(certPath, keyPath string) *composite.Certificate {
			t.Helper()
			data, err := os.ReadFile(certPath)
			if err != nil {
				t.Fatal(err)
			}
			block, _ := pem.Decode(data)
			if block == nil {
				t.Fatal("missing native certificate")
			}
			leaf, err := composite.ParseCompositeSubject(block.Bytes, limits)
			if err != nil || leaf.Profile() != expectedProfile || composite.CheckMixedIssuer(block.Bytes, root, limits) != nil || !classic && leaf.VerifySignature(issuer.PublicKey()) != nil {
				t.Fatal("native signature invalid")
			}
			spki, err := composite.MarshalSubjectPublicKeyInfo(leaf.SubjectPublicKey(), limits)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := localkey.OpenEncrypted(keyPath, rsaProfile, spki, password); err != nil {
				t.Fatal(err)
			}
			return leaf
		}
		monitor.check(t, "/rekey")
		previous, next := load(rsaCertPath, rsaKeyPath), load(nextCert, nextKey)
		if !next.SubjectPublicKey().Replaces(previous.SubjectPublicKey()) || bytes.Equal(previous.SerialDER(), next.SerialDER()) {
			t.Fatal("rekey reused an old key component or serial")
		}
	})
	request[len(request)-1] ^= 1
	badPath := write("bad.csr", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: request}))
	if err := run("sign", badPath, filepath.Join(dir, "rejected.pem")); err == nil {
		t.Fatal("corrupt request accepted")
	}
}
