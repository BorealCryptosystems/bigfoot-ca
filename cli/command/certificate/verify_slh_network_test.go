// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"crypto/x509"
	"flag"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/urfave/cli"
)

func TestSLHCRLEndpointBoundaries(t *testing.T) {
	contextFor := func(endpoint string) *cli.Context {
		t.Helper()
		set := flag.NewFlagSet("slh-crl", flag.ContinueOnError)
		set.String("crl-endpoint", "", "")
		if err := set.Parse([]string{"--crl-endpoint=" + endpoint}); err != nil {
			t.Fatal(err)
		}
		return cli.NewContext(cli.NewApp(), set, nil)
	}
	certificate := &x509.Certificate{}
	if _, err := readSLHLeafCRL(contextFor("file:///etc/passwd"), certificate, 1024); err == nil {
		t.Fatal("non-HTTP CRL scheme accepted")
	}
	var redirected atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		redirected.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer source.Close()
	if _, err := readSLHLeafCRL(contextFor(source.URL), certificate, 1024); err == nil {
		t.Fatal("CRL redirect accepted")
	}
	if redirected.Load() != 0 {
		t.Fatal("CRL redirect followed to another endpoint")
	}
	oversized := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(strings.Repeat("x", 1025)))
	}))
	defer oversized.Close()
	if _, err := readSLHLeafCRL(contextFor(oversized.URL), certificate, 1024); err == nil {
		t.Fatal("oversized CRL accepted")
	}
	failure := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer failure.Close()
	if _, err := readSLHLeafCRL(contextFor(failure.URL), certificate, 1024); err == nil {
		t.Fatal("non-200 CRL response accepted")
	}
	selfSigned := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer selfSigned.Close()
	if _, err := readSLHLeafCRL(contextFor(selfSigned.URL), certificate, 1024); err == nil {
		t.Fatal("untrusted TLS endpoint accepted")
	}
}
