//go:build go1.27

package api

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
)

func TestCompositeCertificateKeyRevocationIsUnauthorized(t *testing.T) {
	limits := composite.DERLimits{
		MaxBytes:    1 << 20,
		MaxDepth:    32,
		MaxElements: 10000,
	}
	for _, profile := range []composite.Profile{
		composite.MLDSA44Ed25519,
		composite.MLDSA65P256,
		composite.MLDSA87P384,
	} {
		key, err := composite.Generate(profile)
		if err != nil {
			t.Fatal(err)
		}
		public, err := key.PublicKey()
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC().Truncate(time.Second)
		template := &x509.Certificate{
			SerialNumber:          big.NewInt(1),
			Subject:               pkix.Name{CommonName: "ACME composite test CA"},
			NotBefore:             now.Add(-time.Hour),
			NotAfter:              now.Add(time.Hour),
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
			SubjectKeyId:          []byte{1, 2, 3, 4},
		}
		der, err := composite.CreateCertificate(template, nil, public, key, limits)
		if err != nil {
			t.Fatal(err)
		}
		got := compositeCertificateKeyRevocationError(der)
		if got == nil || got.Type != acme.NewError(acme.ErrorUnauthorizedType, "unauthorized").Type {
			t.Fatalf("profile %d: composite key revocation error = %v", profile, got)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		payload, err := json.Marshal(revokePayload{Certificate: base64.RawURLEncoding.EncodeToString(der)})
		if err != nil {
			t.Fatal(err)
		}
		store := &acme.MockDB{
			MockGetCertificateBySerial: func(_ context.Context, serial string) (*acme.Certificate, error) {
				if serial != cert.SerialNumber.String() {
					t.Fatalf("queried serial %q, want %s", serial, cert.SerialNumber)
				}
				return &acme.Certificate{Leaf: cert, AccountID: "account-id"}, nil
			},
		}
		ctx := acme.NewProvisionerContext(context.Background(), &provisioner.ACME{Type: "ACME", Name: "acme"})
		ctx = context.WithValue(ctx, payloadContextKey, &payloadInfo{value: payload})
		ctx = context.WithValue(ctx, jwsContextKey, &jose.JSONWebSignature{
			Signatures: []jose.Signature{{Protected: jose.Header{JSONWebKey: &jose.JSONWebKey{}}}},
		})
		ctx = newBaseContext(ctx, store, acme.NewLinker("ca.example.invalid", "acme"))
		request := httptest.NewRequest(http.MethodPost, "https://ca.example.invalid/acme/acme/revoke-cert", nil)
		response := httptest.NewRecorder()
		RevokeCert(response, request.WithContext(ctx))
		if response.Code != http.StatusUnauthorized ||
			!strings.Contains(response.Body.String(), "unauthorized") {
			t.Fatalf("profile %d: handler status=%d body=%s", profile, response.Code, response.Body.String())
		}
	}
	if got := compositeCertificateKeyRevocationError([]byte{1, 2, 3}); got != nil {
		t.Fatalf("non-certificate was classified as composite: %v", got)
	}
	key, err := composite.Generate(composite.MLDSA44Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	public, err := key.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	large := &x509.Certificate{
		SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "large composite"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		ExtraExtensions: []pkix.Extension{{
			Id:    asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 55555, 9},
			Value: make([]byte, composite.MaxTransportChainDERBytes),
		}},
	}
	der, err := composite.CreateCertificate(large, nil, public, key, limits)
	if err != nil {
		t.Fatal(err)
	}
	if len(der) <= composite.MaxTransportChainDERBytes {
		t.Fatalf("test certificate is only %d bytes", len(der))
	}
	if got := compositeCertificateKeyRevocationError(der); got == nil {
		t.Fatal("oversized legacy composite certificate escaped the revocation guard")
	}
	publicClassic, privateClassic, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	classic := &x509.Certificate{
		SerialNumber: big.NewInt(10), Subject: pkix.Name{CommonName: "classic"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
	}
	classicDER, err := x509.CreateCertificate(rand.Reader, classic, classic, publicClassic, privateClassic)
	if err != nil {
		t.Fatal(err)
	}
	if composite.HasRFC10073CertificateSignature(classicDER) {
		t.Fatal("classic certificate signature classified as RFC 10073")
	}
	if got := compositeCertificateKeyRevocationError(classicDER); got != nil {
		t.Fatalf("classic certificate was blocked: %v", got)
	}
}
