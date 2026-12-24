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
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

func exerciseMTCRouteClients(t *testing.T, listener net.Listener, rootPath string, cfg *config.Config, root, mtcIssuer *x509.Certificate) {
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
	for _, prefix := range []string{"", "/1.0"} {
		for _, route := range []string{"/sign", "/renew", "/rekey", "/revoke", "/ssh/sign", "/ssh/hosts", "/admin/admins", "/ra/sign", "/ra/revoke", "/ra/operations", "/scep/scep"} {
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
	t.Log("MTC SDK verified all ten resources and excluded native signing, SSH, RA, SCEP and administration")
}
