// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package issuer

import (
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
)

// preflightLandmarkRelativeTLS exercises a preselected relative certificate
// in a real TLS 1.3 handshake. It does not exercise trust_anchors negotiation.
func preflightLandmarkRelativeTLS(t *testing.T, der []byte,
	private ed25519.PrivateKey, trust certificate.Trust,
	subtree certificate.TrustedSubtree,
) {
	t.Helper()
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	server.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  private,
			Leaf:        leaf,
		}},
	}
	server.StartTLS()
	defer server.Close()

	request := func(policy certificate.Trust) error {
		client := &http.Client{Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS13,
				ServerName:         "example.test",
				InsecureSkipVerify: true,
				VerifyConnection: func(state tls.ConnectionState) error {
					if len(state.PeerCertificates) != 1 {
						return certificate.ErrCertificate
					}
					_, verifyErr := certificate.VerifyLandmarkRelative(
						state.PeerCertificates[0].Raw, policy, subtree)
					return verifyErr
				},
			},
		}}
		defer client.CloseIdleConnections()
		response, requestErr := client.Get(server.URL)
		if requestErr != nil {
			return requestErr
		}
		defer response.Body.Close()
		_, requestErr = io.Copy(io.Discard, response.Body)
		if requestErr != nil {
			return requestErr
		}
		if response.StatusCode != http.StatusNoContent {
			return certificate.ErrCertificate
		}
		return nil
	}
	if err := request(trust); err != nil {
		t.Fatalf("relative MTC TLS handshake rejected: %v", err)
	}
	wrong := trust
	wrong.LogNumber++
	if err := request(wrong); err == nil {
		t.Fatal("relative MTC TLS handshake accepted another log")
	}
	testLandmarkRelativeTrustAnchorTLS(t, der, private, trust, subtree)
}
