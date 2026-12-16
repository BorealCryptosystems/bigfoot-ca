// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package certificate

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// This is a real TLS handshake preflight, not a claim of MTC TLS profile
// interoperability. The client explicitly validates the MTC proof in a
// connection callback that is also invoked for resumed sessions.
func TestMTCTLSPreflightWithExplicitProofValidation(t *testing.T) {
	der, trust, _, _, leafKey := testSignedStandaloneAt(t, time.Now())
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
			PrivateKey:  leafKey,
			Leaf:        leaf,
		}},
	}
	server.StartTLS()
	defer server.Close()

	request := func(policy Trust) error {
		client := &http.Client{Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS13,
				ServerName:         "example.test",
				InsecureSkipVerify: true,
				VerifyConnection: func(cs tls.ConnectionState) error {
					if len(cs.PeerCertificates) != 1 {
						return ErrCertificate
					}
					_, verifyErr := VerifyStandalone(cs.PeerCertificates[0].Raw, policy)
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
			return ErrCertificate
		}
		return nil
	}
	if err := request(trust); err != nil {
		t.Fatalf("real TLS exchange with MTC proof rejected: %v", err)
	}
	wrong := trust
	wrong.CAID = []byte{0x81, 0xfd, 0x59, 3}
	if err := request(wrong); err == nil {
		t.Fatal("TLS exchange accepted the wrong MTC CA identity")
	}
}
