//go:build go1.27

package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
)

func TestACMEValidateMLDSAJWS(t *testing.T) {
	const requestURL = "https://ca.example.test/acme/p06/new-account"
	for _, algorithm := range []string{jose.MLDSA44, jose.MLDSA65, jose.MLDSA87} {
		t.Run(algorithm, func(t *testing.T) {
			key, err := jose.GenerateJWK(jose.AKP, algorithm, algorithm, "sig", "", 0)
			if err != nil {
				t.Fatal(err)
			}
			public := key.Public()
			if !validMLDSAJWSKey(algorithm, &public) {
				t.Fatal("generated public key was rejected")
			}
			wrongAlgorithm := public
			wrongAlgorithm.Algorithm = jose.ES256
			if validMLDSAJWSKey(algorithm, &wrongAlgorithm) {
				t.Fatal("JWK algorithm mismatch was accepted")
			}
			wrongKey := public
			wrongKey.Key = nil
			if validMLDSAJWSKey(algorithm, &wrongKey) {
				t.Fatal("empty JWK key was accepted")
			}

			options := new(jose.SignerOptions)
			options.WithHeader("jwk", &public)
			options.WithHeader("nonce", "p06-nonce")
			options.WithHeader("url", requestURL)
			signer, err := jose.NewSigner(jose.SigningKey{
				Algorithm: jose.SignatureAlgorithm(algorithm),
				Key:       key.Key,
			}, options)
			if err != nil {
				t.Fatal(err)
			}
			signed, err := signer.Sign([]byte("{}"))
			if err != nil {
				t.Fatal(err)
			}
			raw, err := signed.CompactSerialize()
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := jose.ParseJWS(raw)
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.WithValue(context.Background(), jwsContextKey, parsed)
			ctx = newBaseContext(ctx, &acme.MockDB{
				MockDeleteNonce: func(context.Context, acme.Nonce) error { return nil },
			})
			request := httptest.NewRequest(http.MethodPost, requestURL, http.NoBody).WithContext(ctx)
			response := httptest.NewRecorder()
			called := false
			validateJWS(func(w http.ResponseWriter, _ *http.Request) {
				called = true
				w.WriteHeader(http.StatusNoContent)
			})(response, request)
			if response.Code != http.StatusNoContent || !called {
				t.Fatalf("valid ML-DSA JWS rejected: status %d", response.Code)
			}

			parsed.Signatures[0].Protected.Algorithm = jose.ES256
			response = httptest.NewRecorder()
			called = false
			validateJWS(func(http.ResponseWriter, *http.Request) { called = true })(response, request)
			if response.Code != http.StatusBadRequest || called {
				t.Fatalf("algorithm mismatch passed: status %d", response.Code)
			}
		})
	}
}
