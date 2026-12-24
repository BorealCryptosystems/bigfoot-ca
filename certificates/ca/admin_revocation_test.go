// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
)

// Tests here force-stop a real server and then open its durable store.
// On Windows use bbolt from the outset. Badger may require a writable
// value-log truncation after Kill, which an offline reader must never do.
func administrationInitArgs(subject string, args ...string) []string {
	if runtime.GOOS == "windows" {
		return args
	}
	return append(args, "--remote-management", "--admin-subject="+subject)
}

func configureStatusTest(t *testing.T, home, point, subject string) {
	t.Helper()
	path := filepath.Join(home, "config", "ca.json")
	cfg, err := config.LoadConfiguration(path)
	if err != nil {
		t.Fatal("missing service configuration")
	}
	if runtime.GOOS == "windows" {
		provisioners := cfg.AuthorityConfig.Provisioners
		cfg.AuthorityConfig.Provisioners = nil
		cfg.AuthorityConfig.EnableAdmin = true
		cfg.DB.Type = "bbolt"
		cfg.DB.DataSource = filepath.Join(home, "stopped.db")
		if err := InitializeLocalAdministration(cfg, provisioners, subject); err != nil {
			t.Fatalf("initialize local administration: %v", err)
		}
	}
	cfg.CRL = &config.CRLConfig{Enabled: true, CacheDuration: &provisioner.Duration{Duration: time.Hour}, IDPurl: point}
	if err := cfg.Save(path); err != nil {
		t.Fatal("cannot enable delayed publication")
	}
}

func exerciseRevocationReads(t *testing.T, binary, home, endpoint, pw, root, adminCert, adminKey, targetFile string,
	chain []*x509.Certificate, key any, admin, nonAdmin *AdminClient, hc *http.Client, roots *x509.CertPool) {
	t.Helper()
	check := func(stage string, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s failed (%T)", stage, err)
		}
	}
	if len(chain) < 2 {
		t.Fatal("missing target issuer")
	}
	cfgPath := filepath.Join(home, "config", "ca.json")
	cfg, err := config.LoadConfiguration(cfgPath)
	check("read config", err)
	id := cfg.AuthorityConfig.AuthorityID
	if id == "" {
		id = "00000000-0000-0000-0000-000000000000"
	}
	query := authority.RevocationQuery{AuthorityID: id, IssuerSHA256: fmt.Sprintf("%x", sha256.Sum256(chain[1].Raw)), Serial: chain[0].SerialNumber.String()}
	path := revocationPath(query)
	for _, test := range []struct {
		path   string
		status int
	}{{path, 401}, {strings.TrimPrefix(path, "/admin"), 404}} {
		res, err := hc.Get(endpoint + test.path)
		check("anonymous status", err)
		res.Body.Close()
		if res.StatusCode != test.status {
			t.Fatalf("unsigned status returned %d", res.StatusCode)
		}
	}
	if _, err := nonAdmin.RevocationStatus(t.Context(), query); err == nil {
		t.Fatal("non-administrator read status")
	}
	for _, field := range []string{"authority", "issuer", "zero", "leading", "slash", "oversized"} {
		q := query
		switch field {
		case "authority":
			q.AuthorityID = "another"
		case "issuer":
			q.IssuerSHA256 = strings.Repeat("a", 64)
		case "zero":
			q.Serial = "0"
		case "leading":
			q.Serial = "01"
		case "slash":
			q.Serial = "../1"
		case "oversized":
			q.Serial = strings.Repeat("9", 49)
		}
		if _, err := admin.RevocationStatus(t.Context(), q); err == nil {
			t.Fatalf("invalid %s accepted", field)
		}
	}
	absent := query
	absent.Serial = "1"
	missing, err := admin.RevocationStatus(t.Context(), absent)
	check("missing serial", err)
	if missing.State != authority.RevocationNotFound {
		t.Fatal("missing serial not distinguished")
	}
	run := func(args ...string) ([]byte, error) { return exec.Command(binary, args...).Output() }
	status := func(offline bool, expected string) *authority.RevocationReport {
		t.Helper()
		args := []string{"ca", "revocation", "status", query.Serial, "--authority-id=" + id, "--issuer-sha256=" + query.IssuerSHA256, "--json"}
		if offline {
			args = append(args, "--offline", "--ca-config="+cfgPath)
		} else {
			args = append(args, "--ca-url="+endpoint, "--root="+root, "--admin-cert="+adminCert, "--admin-key="+adminKey, "--admin-password-file="+pw)
		}
		data, err := run(args...)
		check("status CLI", err)
		var report authority.RevocationReport
		check("status JSON", json.Unmarshal(data, &report))
		if report.RevocationQuery != query || report.State != expected || report.Publication == nil || report.Publication.Present != (expected == authority.RevocationPublished) {
			t.Fatalf("status %s, expected %s, has publication %t", report.State, expected, report.Publication != nil)
		}
		return &report
	}
	status(false, authority.RevocationNotRecorded)
	client, err := NewClient(endpoint, WithRootFile(root))
	check("revocation client", err)
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12,
		Certificates: []tls.Certificate{{Certificate: [][]byte{chain[0].Raw, chain[1].Raw}, PrivateKey: key}}}}
	defer tr.CloseIdleConnections()
	result, err := client.RevokeWithContext(t.Context(), &api.RevokeRequest{Serial: query.Serial, Passive: true}, tr)
	check("record", err)
	if result.Status != "ok" {
		t.Fatal("missing recording confirmation")
	}
	prior := status(false, authority.RevocationRecorded)
	data, err := client.CRLWithContext(t.Context())
	check("download snapshot", err)
	snapshot := filepath.Join(home, "before.crl")
	check("store snapshot", os.WriteFile(snapshot, data, 0600))
	inspect := []string{"crl", "inspect", "--target-chain=" + targetFile, "--ca=" + root, "--format=json"}
	for _, args := range [][]string{{snapshot}, {"--ca-url=" + endpoint, "--root=" + root}} {
		out, err := run(append(inspect, args...)...)
		check("inspect publication", err)
		var proof struct {
			Number  string
			Present bool
			Serial  string
		}
		check("inspect json", json.Unmarshal(out, &proof))
		if proof.Number != prior.Publication.Number || proof.Serial != query.Serial || proof.Present {
			t.Fatal("wrong delayed publication")
		}
	}
	var receipt struct {
		State  string `json:"state"`
		Issuer string `json:"issuerSHA256"`
		Number string `json:"number"`
	}
	regenerate := func(pin string) error {
		out, err := run("crl", "regenerate", "--ca-config="+cfgPath, "--issuer-sha256="+pin, "--password-file="+pw, "--json")
		if err != nil {
			if len(out) != 0 {
				t.Fatal("refused generation emitted a receipt")
			}
			return err
		}
		check("publication receipt", json.Unmarshal(out, &receipt))
		return nil
	}
	if regenerate(query.IssuerSHA256) == nil {
		t.Fatal("concurrent writer admitted")
	}
	t.Cleanup(func() {
		if t.Failed() {
			return
		}
		previous, err := config.LoadConfiguration(cfgPath)
		check("load stopped service", err)
		previous.Restoration = "suspended"
		if _, err := RevocationStatusOffline(previous, query); err == nil {
			t.Fatal("suspended authority allowed offline reads")
		}
		if _, err := RegenerateLocalCRL(previous, query.IssuerSHA256, nil); err == nil {
			t.Fatal("suspended authority allowed regeneration")
		}
		previous.Restoration = ""
		previous.AuthorityConfig.AuthorityID = "unrelated"
		if _, err := RevocationStatusOffline(previous, query); err == nil {
			t.Fatal("foreign authority read stopped store")
		}
		if _, err := RegenerateLocalCRL(previous, query.IssuerSHA256, nil); err == nil {
			t.Fatal("foreign authority regenerated")
		}
		missing, err := config.LoadConfiguration(cfgPath)
		check("load missing service test", err)
		missing.DB.DataSource = filepath.Join(home, "missing-store")
		if _, err := RevocationStatusOffline(missing, query); err == nil {
			t.Fatal("absent store accepted")
		}
		if _, err := RegenerateLocalCRL(missing, query.IssuerSHA256, nil); err == nil {
			t.Fatal("absent store regenerated")
		}
		if _, err := os.Stat(missing.DB.DataSource); !os.IsNotExist(err) {
			t.Fatal("refused operation created a store")
		}
		if regenerate(strings.Repeat("b", 64)) == nil {
			t.Fatal("foreign issuer could regenerate")
		}
		refused := status(true, authority.RevocationRecorded)
		if refused.Publication.Number != prior.Publication.Number {
			t.Fatal("read or refused refresh changed publication")
		}
		check("exclusive offline refresh", regenerate(query.IssuerSHA256))
		final := status(true, authority.RevocationPublished)
		if receipt.State != "PUBLISHED" || receipt.Issuer != query.IssuerSHA256 || receipt.Number != final.Publication.Number {
			t.Fatal("regeneration receipt does not identify the stored publication")
		}
		if final.Publication.Number == prior.Publication.Number {
			t.Fatal("publication number did not advance")
		}
		if _, err := run(append(inspect, "--minimum-number="+final.Publication.Number, snapshot)...); err == nil {
			t.Fatal("older list accepted")
		}
	})
}

func TestRevocationStatusRejectsContradictoryResponse(t *testing.T) {
	for _, state := range []string{"", "ACTIVE", authority.RevocationPublished} {
		if validRevocationReport(&authority.RevocationReport{State: state}) {
			t.Fatal("unconfirmed state accepted")
		}
	}
}
