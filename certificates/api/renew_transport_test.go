package api

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/minica"
)

func TestRenewalProofCannotFallBackToTransport(t *testing.T) {
	mini, err := minica.New()
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "https://localhost/renew", nil)
	chain := []*x509.Certificate{mini.Intermediate, mini.Root}
	r.TLS = &tls.ConnectionState{PeerCertificates: chain, VerifiedChains: [][]*x509.Certificate{chain}}
	peer, proof, err := getPeerCertificate(r)
	if err != nil || peer != mini.Intermediate || proof != "" {
		t.Fatal("verified peer unavailable")
	}
	for _, values := range [][]string{{"Basic irrelevant"}, {"Bearer "}, {"Bearer a", "Bearer b"}, {"Bearer a, Bearer b"}} {
		r.Header[authorizationHeader] = values
		peer, _, err := getPeerCertificate(r)
		if err == nil || peer != nil {
			t.Fatal("malformed proof selected the transport identity")
		}
	}
}
