// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/smallstep/nosql/database"
)

func exerciseMTCRouteClients(t *testing.T, listener net.Listener, rootPath string, cfg *config.Config, root, mtcIssuer *x509.Certificate, store *db.DB) {
	t.Helper()
	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	origin := "https://" + net.JoinHostPort("localhost", port)
	client, err := NewClient(origin, WithRootFile(rootPath))
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	info, err := client.HealthWithContext(ctx)
	if err != nil || info.Status != "ok" {
		t.Fatalf("health: %v", err)
	}
	version, err := client.VersionWithContext(ctx)
	if err != nil || version.Version == "" {
		t.Fatalf("version: %v", err)
	}
	trust, err := client.RootWithContext(ctx, fmt.Sprintf("%x", sha256.Sum256(root.Raw)))
	if err != nil || !trust.RootPEM.Equal(root) {
		t.Fatalf("root: %v", err)
	}
	if _, err := client.RootWithContext(ctx, strings.Repeat("0", 64)); err == nil {
		t.Fatal("unrecognized root fingerprint accepted")
	}
	provisioners, err := client.ProvisionersWithContext(ctx)
	if err != nil || len(provisioners.Provisioners) != 1 || provisioners.Provisioners[0].GetName() != "mtc-test" {
		t.Fatalf("provisioners: %v", err)
	}
	tlsIssuer, err := pemutil.ReadCertificate(cfg.IntermediateCert)
	if err != nil {
		t.Fatal(err)
	}
	for _, pem := range []bool{false, true} {
		roots, err := client.RootsBundleWithContext(ctx, pem)
		if err != nil || len(roots.Certificates) != 1 || !roots.Certificates[0].Equal(root) {
			t.Fatalf("root list pem=%t: %v", pem, err)
		}
		chain, err := client.IntermediatesWithContext(ctx, []*x509.Certificate{root}, pem)
		if err != nil || len(chain.Certificates) != 1 || !chain.Certificates[0].Equal(tlsIssuer) {
			t.Fatalf("intermediates pem=%t: %v", pem, err)
		}
	}
	other, err := pemutil.ReadCertificate(cfg.FederatedRoots[0])
	if err != nil {
		t.Fatal(err)
	}
	federation, err := client.FederationBundleWithContext(ctx)
	if err != nil || len(federation.Certificates) != 2 {
		t.Fatalf("federation: %v", err)
	}
	first, second := federation.Certificates[0], federation.Certificates[1]
	if !(first.Equal(root) && second.Equal(other) || first.Equal(other) && second.Equal(root)) {
		t.Fatal("unexpected federation")
	}
	der, err := client.CRLWithContext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	crl, err := x509.ParseRevocationList(der)
	now := time.Now()
	if err != nil || crl.CheckSignatureFrom(mtcIssuer) != nil || !bytes.Equal(crl.RawIssuer, mtcIssuer.RawSubject) ||
		crl.Number == nil || crl.Number.Sign() < 0 || crl.ThisUpdate.After(now) || !crl.NextUpdate.After(now) {
		t.Fatal("MTC CRL signer or freshness mismatch")
	}
	// The live bbolt backend returns copies of each key and value in cursor
	// order. Include overwrites in the check, not just new record counts.
	snapshot := func() map[string][]*database.Entry {
		t.Helper()
		result := make(map[string][]*database.Entry)
		for _, bucket := range []string{
			"used_ott", "x509_certs", "x509_certs_data", "revoked_x509_certs", "x509_crl",
			"ssh_certs", "revoked_ssh_certs", "ssh_users", "ssh_hosts", "ssh_host_principals",
		} {
			rows, err := store.List([]byte(bucket))
			if err != nil {
				t.Fatalf("cannot inspect %s", bucket)
			}
			result[bucket] = rows
		}
		return result
	}
	before := snapshot()
	for _, prefix := range []string{"", "/1.0"} {
		for _, route := range []string{"/sign", "/renew", "/rekey", "/revoke", "/ssh/sign", "/ssh/rekey", "/ssh/renew", "/ssh/revoke", "/ssh/hosts", "/admin/admins", "/ra/sign", "/ra/revoke", "/ra/operations", "/scep/scep"} {
			method := http.MethodPost
			if route == "/ssh/hosts" || route == "/admin/admins" || route == "/ra/operations" || route == "/scep/scep" {
				method = http.MethodGet
			}
			req, err := http.NewRequestWithContext(ctx, method, origin+prefix+route, nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := client.client.Do(req)
			if err != nil {
				t.Fatalf("MTC role isolation %s: %v", route, err)
			}
			if err := resp.Body.Close(); err != nil || resp.StatusCode != http.StatusNotFound || resp.Header.Get("Location") != "" {
				t.Fatalf("MTC role isolation %s: %d", prefix+route, resp.StatusCode)
			}
		}
	}
	if !reflect.DeepEqual(before, snapshot()) {
		t.Fatal("a rejected cross-protocol call changed X.509, SSH or token state")
	}
	t.Log("MTC SDK verified all ten resources, rejected cross-protocol routes and preserved X.509, SSH and token records")
}
