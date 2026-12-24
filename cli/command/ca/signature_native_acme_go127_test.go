//go:build go1.27

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func TestNativeSigningACMECLI(t *testing.T) {
	binary := buildCompositeCLI(t, t.TempDir())
	for _, issuer := range []string{"SLH-DSA-SHA2-128f", "ML-DSA-44", "classic"} {
		t.Run(issuer, func(t *testing.T) { exerciseNativeSigningACME(t, binary, issuer) })
	}
}

func exerciseNativeSigningACME(t *testing.T, binary, issuer string) {
	t.Helper()
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	password := []byte(rand.Text())
	defer clear(password)
	pass := write("subject.pass", password)
	keyPath := func(name string, key crypto.Signer) string {
		t.Helper()
		enc, err := pemutil.Serialize(key, pemutil.WithPassword(password))
		if err != nil {
			t.Fatal(err)
		}
		return write(name, pem.EncodeToMemory(enc))
	}
	limits := utils.SLHDERLimits(1 << 20)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(48 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	var signer crypto.Signer
	var err error
	switch issuer {
	case "classic":
		_, signer, err = ed25519.GenerateKey(rand.Reader)
	case "ML-DSA-44":
		signer, err = mldsa.GenerateKey(mldsa.MLDSA44())
	default:
		profile, profileErr := slhSubjectProfile(issuer)
		if profileErr != nil {
			t.Fatal(profileErr)
		}
		signer, err = slhdsa.GenerateKey(rand.Reader, profile)
	}
	if err != nil {
		t.Fatal(err)
	}
	var root []byte
	if _, ok := signer.(*slhdsa.PrivateKey); ok {
		root, err = composite.CreateSLHCertificateFromIssuer(template, nil, signer.Public(), signer, limits)
	} else {
		root, err = x509.CreateCertificate(rand.Reader, template, template, signer.Public(), signer)
	}
	if err != nil {
		t.Fatal(err)
	}
	anchor := write("issuer.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root}))
	policy := &provisioner.SignaturePolicy{AllowedProfiles: []string{"Ed25519", "ML-DSA-65", "SLH-DSA-SHA2-128f", "HashSLH-DSA-SHA2-128f"}}
	cfg := &config.Config{
		Root: []string{anchor}, IntermediateCert: anchor, IntermediateKey: keyPath("issuer.key", signer),
		Address: "127.0.0.1:0", ACMEAddress: "127.0.0.1:9001", ACMEPublicURL: "https://127.0.0.1:9001",
		DNSNames: []string{"127.0.0.1"},
		AuthorityConfig: &config.AuthConfig{AuthorityID: "native-test-" + rand.Text(), X509Profile: issuer,
			Provisioners: provisioner.List{&provisioner.ACME{Type: "ACME", Name: "test", SignaturePolicy: policy}}},
		DB: &db.Config{Type: "bbolt", DataSource: filepath.Join(dir, "test.db")},
	}
	service := anchor
	if _, ok := signer.(*slhdsa.PrivateKey); ok {
		pub, key, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		template.SerialNumber = big.NewInt(2)
		template.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)}
		template.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature
		raw, e := x509.CreateCertificate(rand.Reader, template, template, pub, key)
		if e != nil {
			t.Fatal(e)
		}
		service = write("service.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}))
		cfg.ServiceTLS = &config.ServiceTLSConfig{Cert: service, Key: keyPath("service.key", key), Root: service}
	}
	var requests signedRecoveryRequests
	server, _, webroot := newSignedACMEServer(t, cfg, password, requests.observe)
	invoke := runCompositeCLI(t, binary, dir)
	account := filepath.Join(dir, "account.jwe")
	accountPass := write("account.pass", []byte(rand.Text()))
	run := func(action string, args ...string) error {
		return invoke(append([]string{action, "--acme=" + server.URL + "/acme/test/directory",
			"--acme-account-file=" + account, "--acme-account-password-file=" + accountPass,
			"--root=" + service, "--ca-root=" + anchor, "--webroot=" + webroot}, args...)...)
	}
	for _, name := range policy.AllowedProfiles {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(dir, name)
			kty := name
			if name == "Ed25519" {
				kty = "OKP"
			}
			if err := run("certificate", "--kty="+kty, "--password-file="+pass, "127.0.0.1", path+".pem", path+".key"); err != nil {
				t.Fatal(err)
			}
			checkSignedOrderFiles(t, server.URL, account, path+".pem.order")
			read := func(path string) *x509.Certificate {
				t.Helper()
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				block, _ := pem.Decode(data)
				if block == nil || composite.CheckMixedIssuer(block.Bytes, root, limits) != nil {
					t.Fatal("invalid mixed signature")
				}
				leaf, err := composite.ParseMixedCertificate(block.Bytes, limits)
				if err != nil {
					t.Fatal(err)
				}
				actual, err := provisioner.SignatureSubjectName(leaf.PublicKey)
				if err != nil || actual != name {
					t.Fatalf("incorrect subject %v", err)
				}
				return leaf
			}
			leaf := read(path + ".pem")
			before := requests.snapshot()
			state := requests.state(t)
			retrieve := func(source, proof, output string, options ...string) error {
				args := []string{"acme", "order", "retrieve", "--acme=" + server.URL + "/acme/test/directory",
					"--acme-account-file=" + account, "--acme-account-password-file=" + accountPass,
					"--root=" + service, "--ca-root=" + anchor, "--order-file=" + source + ".order", "--kty=" + kty}
				args = append(args, options...)
				if err := invoke(append(args, "127.0.0.1", output, proof)...); err != nil {
					return err
				}
				inferred := []string{"certificate", "--retrieve-order"}
				for _, arg := range args[3:] {
					if arg != "--kty="+kty {
						inferred = append(inferred, arg)
					}
				}
				if err := invoke(append(inferred, "127.0.0.1", output+".inferred", proof)...); err != nil {
					return err
				}
				if !bytes.Equal(read(output).Raw, read(output+".inferred").Raw) {
					t.Fatal("inferred recovery changed certificate")
				}
				return nil
			}
			if err := retrieve(path+".pem", path+".key", path+".copy", "--password-file="+pass); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(read(path+".copy").Raw, leaf.Raw) {
				t.Fatal("recovered certificate differs")
			}
			if err := retrieve(path+".pem", path+".key", path+".wrong", "--password-file="+pass, "--expected-eku=codeSigning"); err == nil {
				t.Fatal("wrong usage accepted")
			}
			if err := retrieve(path+".pem", path+".key", path+".wrong", "--password-file="+pass, "--san=other.invalid"); err == nil {
				t.Fatal("wrong identity accepted")
			}
			if _, err := os.Stat(path + ".wrong"); !os.IsNotExist(err) {
				t.Fatal("installed mismatched certificate")
			}
			if requests.snapshot() != before || requests.state(t) != state {
				t.Fatal("subject recovery initiated a mutation")
			}
			keyPEM, err := os.ReadFile(path + ".key")
			if err != nil {
				t.Fatal(err)
			}
			key, err := pemutil.ParseKey(keyPEM, pemutil.WithPassword(password))
			if err != nil {
				t.Fatal(err)
			}
			csr := &x509.CertificateRequest{Subject: pkix.Name{CommonName: "127.0.0.1"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
			var der []byte
			if slh, ok := key.(*slhdsa.PrivateKey); ok {
				der, err = composite.CreateSLHCertificateRequest(csr, slh, limits)
			} else {
				der, err = x509.CreateCertificateRequest(rand.Reader, csr, key)
			}
			if err != nil {
				t.Fatal(err)
			}
			supplied := write(name+".csr", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
			if err := run("sign", supplied, path+".signed"); err != nil {
				t.Fatal(err)
			}
			other := read(path + ".signed")
			before = requests.snapshot()
			state = requests.state(t)
			if err := retrieve(path+".signed", supplied, path+".signed-copy"); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(read(path+".signed-copy").Raw, other.Raw) {
				t.Fatal("wrong recovered CSR certificate")
			}
			if !bytes.Equal(leaf.RawSubjectPublicKeyInfo, other.RawSubjectPublicKeyInfo) || leaf.SerialNumber.Cmp(other.SerialNumber) == 0 {
				t.Fatal("supplied CSR changed key or reused serial")
			}
			if requests.snapshot() != before || requests.state(t) != state {
				t.Fatal("CSR recovery initiated a mutation")
			}
			if issuer == "classic" && name == "Ed25519" {
				exerciseSignedReplacement(t, &requests, invoke, server.URL, webroot, service,
					anchor, account, accountPass, path, supplied, leaf, der)
			}
		})
	}
	denied := filepath.Join(dir, "denied")
	if err := run("certificate", "--kty=EC", "--password-file="+pass, "127.0.0.1", denied, denied+".key"); err == nil {
		t.Fatal("excluded ECDSA subject was signed")
	}
	if _, err := os.Lstat(denied); !os.IsNotExist(err) {
		t.Fatal("certificate installed on refusal")
	}
	checkSignedOrderFiles(t, server.URL, account, denied+".order")
}
