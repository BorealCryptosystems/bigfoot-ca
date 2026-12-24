// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite/localkey"
)

type retirementTrust struct {
	rootDER []byte
	rootCRL []byte
	options composite.ChainOptions
}

// Restart the old service at the same URL and operate a second generation
// with the same DN but independent database, service URL and signing key.
func testRetiredGeneration(t *testing.T, binary, configuration string, client *http.Client,
	issuer, leaf, cached []byte, root *composite.Certificate, rootKey *composite.PrivateKey,
	profile composite.Profile, limits composite.DERLimits, token func(string, string, string) string, csr string, trust retirementTrust) {
	t.Helper()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	old, err := config.LoadConfiguration(configuration)
	check(err)
	next, err := config.LoadConfiguration(configuration)
	check(err)
	old.AuthorityConfig.RevocationOnlyIssuerSHA256 = fmt.Sprintf("%x", sha256.Sum256(issuer))
	start := func(cfg *config.Config, options ...string) func() {
		t.Helper()
		file := filepath.Join(t.TempDir(), "ca.json")
		check(cfg.Save(file))
		ctx, cancel := context.WithCancel(t.Context())
		command := exec.CommandContext(ctx, binary, append([]string{file}, options...)...)
		command.Env = append(os.Environ(), "BIGFOOTPATH="+filepath.Dir(file))
		if err := command.Start(); err != nil {
			cancel()
			t.Fatal(err)
		}
		stop := func() { cancel(); _ = command.Wait() }
		// Same startup supervision bound as the binary lifecycle fixture.
		deadline := time.Now().Add(30 * time.Second)
		for time.Now().Before(deadline) {
			resp, err := client.Get("https://" + cfg.Address + "/health")
			if err == nil {
				resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					return stop
				}
			}
			time.Sleep(100 * time.Millisecond)
		}
		stop()
		t.Fatal("issuer did not restart")
		return nil
	}
	stopOld := start(old)
	defer stopOld()
	post := func(cfg *config.Config, path string, request any, expected int) []byte {
		t.Helper()
		data, err := json.Marshal(request)
		check(err)
		resp, err := client.Post("https://"+cfg.Address+path, "application/json", bytes.NewReader(data))
		check(err)
		defer resp.Body.Close()
		if resp.StatusCode != expected {
			t.Fatalf("%s returned %d, expected %d", path, resp.StatusCode, expected)
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		check(err)
		return body
	}
	sign := func(cfg *config.Config, id string, expected int) []byte {
		return post(cfg, "/sign", map[string]any{"csr": csr,
			"ott": token(id, "subject.example.invalid", cfg.GetAudiences().Sign[0])}, expected)
	}
	sign(old, "retired", http.StatusForbidden)
	for _, path := range []string{"/renew", "/rekey", "/acme/ca/order/1/finalize", "/1.0/ra/sign"} {
		post(old, path, struct{}{}, http.StatusForbidden)
	}

	folder := t.TempDir()
	next.DB.DataSource = filepath.Join(folder, "successor.db")
	next.IntermediateCert = filepath.Join(folder, "issuer.crt")
	next.IntermediateKey = filepath.Join(folder, "issuer.key")
	spki, err := localkey.CreateEncrypted(next.IntermediateKey, profile, []byte(next.Password))
	check(err)
	key, err := localkey.OpenEncrypted(next.IntermediateKey, profile, spki, []byte(next.Password))
	check(err)
	successor, err := composite.CreateCertificateFromIssuer(&x509.Certificate{
		SerialNumber: big.NewInt(5), Subject: pkix.Name{CommonName: "composite issuer"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(12 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}, root, key.PublicKey(), rootKey, limits)
	check(err)
	check(os.WriteFile(next.IntermediateCert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: successor}), 0600))
	l, err := net.Listen("tcp", "127.0.0.1:0")
	check(err)
	next.Address = l.Addr().String()
	check(l.Close())
	next.CRL.IDPurl = "https://" + next.Address + "/1.0/crl"
	stopNext := start(next, "--initialize-local-store")
	defer stopNext()
	var issued SignResponse
	check(json.Unmarshal(sign(next, "successor", http.StatusCreated), &issued))
	if len(issued.CertChainPEM) != 2 || !bytes.Equal(issued.CertChainPEM[1].Raw, successor) {
		t.Fatal("wrong successor")
	}
	outgoing, err := x509.ParseCertificate(leaf)
	check(err)
	active := issued.ServerPEM.Certificate
	if active.SerialNumber.Cmp(outgoing.SerialNumber) == 0 {
		t.Fatal("serial reused")
	}
	previous, err := composite.ParseRevocationList(cached, limits)
	check(err)
	first, err := previous.Metadata()
	check(err)
	readCRL := func(cfg *config.Config) []byte {
		t.Helper()
		resp, err := client.Get(cfg.CRL.IDPurl)
		check(err)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("CRL HTTP %d", resp.StatusCode)
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
		check(err)
		if len(raw) > 1<<20 {
			t.Fatal("oversized CRL")
		}
		return raw
	}
	verify := func(cfg *config.Config, der, wrongIssuer []byte, crt *x509.Certificate, id string) {
		t.Helper()
		parent, err := composite.ParseCertificate(der, limits)
		check(err)
		signed, err := composite.ParseCertificate(crt.Raw, limits)
		check(err)
		check(signed.VerifySignature(parent.SubjectPublicKey()))
		other, err := composite.ParseCertificate(wrongIssuer, limits)
		check(err)
		if signed.VerifySignature(other.SubjectPublicKey()) == nil {
			t.Fatal("same-name issuer substitution accepted")
		}
		verifyPath := func(crl []byte) error {
			options := trust.options
			options.Time = time.Now().UTC()
			_, err := composite.VerifyChain(trust.rootDER, [][]byte{der, crt.Raw}, [][]byte{trust.rootCRL, crl}, options)
			return err
		}
		check(verifyPath(readCRL(cfg)))
		if !slices.Contains(crt.CRLDistributionPoints, cfg.CRL.IDPurl) {
			t.Fatal("wrong distribution point")
		}
		serial := crt.SerialNumber.String()
		post(cfg, "/revoke", map[string]any{"serial": serial, "passive": true,
			"ott": token(id, serial, cfg.GetAudiences().Revoke[0])}, http.StatusOK)
		raw := readCRL(cfg)
		if verifyPath(raw) == nil {
			t.Fatal("revoked generation still validates")
		}
		list, err := composite.ParseRevocationList(raw, limits)
		check(err)
		check(list.VerifySignature(parent.SubjectPublicKey()))
		meta, err := list.Metadata()
		check(err)
		if !meta.NextUpdate.After(time.Now()) || meta.ThisUpdate.After(time.Now()) ||
			cfg == old && meta.Number.Cmp(first.Number) <= 0 {
			t.Fatal("obsolete CRL")
		}
		count := 0
		for _, entry := range meta.RevokedCertificateEntries {
			if entry.SerialNumber.Cmp(crt.SerialNumber) == 0 {
				count++
			}
		}
		if count != 1 {
			t.Fatalf("expected one entry at original publication URL, got %d", count)
		}
		if cfg == old {
			for _, previousEntry := range first.RevokedCertificateEntries {
				if !slices.ContainsFunc(meta.RevokedCertificateEntries, func(entry x509.RevocationListEntry) bool {
					return entry.SerialNumber.Cmp(previousEntry.SerialNumber) == 0
				}) {
					t.Fatal("retirement discarded an earlier revocation")
				}
			}
		}
	}
	verify(old, issuer, successor, outgoing, "outgoing-revoke")
	verify(next, successor, issuer, active, "successor-revoke")
}
