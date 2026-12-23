package jose

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	gojose "github.com/go-jose/go-jose/v4"
)

type compositeTestSigner struct {
	key *composite.PrivateKey
	alg gojose.SignatureAlgorithm
}

func compositeTokenAtSize(t *testing.T, compact string, size int) string {
	t.Helper()
	parts := strings.Split(compact, ".")
	if len(parts) != 3 {
		t.Fatal("compact test token is invalid")
	}
	header, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	const prefix = `{"sub":"subject","pad":"`
	const suffix = `"}`
	for spaces := 0; spaces < 4; spaces++ {
		paddedHeader := append(bytes.Clone(header), bytes.Repeat([]byte{' '}, spaces)...)
		encodedHeader := base64.RawURLEncoding.EncodeToString(paddedHeader)
		payloadLength := size - len(encodedHeader) - len(parts[2]) - 2
		for rawLength := base64.RawURLEncoding.DecodedLen(payloadLength) - 3; rawLength <= base64.RawURLEncoding.DecodedLen(payloadLength)+3; rawLength++ {
			paddingLength := rawLength - len(prefix) - len(suffix)
			if paddingLength < 0 || base64.RawURLEncoding.EncodedLen(rawLength) != payloadLength {
				continue
			}
			payload := prefix + strings.Repeat("x", paddingLength) + suffix
			result := encodedHeader + "." +
				base64.RawURLEncoding.EncodeToString([]byte(payload)) + "." + parts[2]
			if len(result) == size {
				return result
			}
		}
	}
	t.Fatalf("cannot construct compact token of %d bytes", size)
	return ""
}

func (signer compositeTestSigner) Public() *gojose.JSONWebKey { return nil }
func (signer compositeTestSigner) Algs() []gojose.SignatureAlgorithm {
	return []gojose.SignatureAlgorithm{signer.alg}
}
func (signer compositeTestSigner) SignPayload(payload []byte, alg gojose.SignatureAlgorithm) ([]byte, error) {
	if alg != signer.alg {
		return nil, errors.New("wrong composite test algorithm")
	}
	return signer.key.Sign(payload, nil)
}

func TestParseCompositeX5cInsecure(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite token requires Go 1.27")
	}
	for _, profile := range []composite.Profile{
		composite.MLDSA44Ed25519,
		composite.MLDSA65P256,
		composite.MLDSA87P384,
	} {
		limits := composite.DERLimits{MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000}
		now := time.Now().UTC()
		rootKey, err := composite.Generate(profile)
		if err != nil {
			t.Fatal(err)
		}
		rootPublic, err := rootKey.PublicKey()
		if err != nil {
			t.Fatal(err)
		}
		rootDER, err := composite.CreateCertificate(&x509.Certificate{
			SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "composite root"},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
			IsCA: true, BasicConstraintsValid: true,
			KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		}, nil, rootPublic, rootKey, limits)
		if err != nil {
			t.Fatal(err)
		}
		root, err := composite.ParseCertificate(rootDER, limits)
		if err != nil {
			t.Fatal(err)
		}
		leafKey, err := composite.Generate(profile)
		if err != nil {
			t.Fatal(err)
		}
		leafPublic, err := leafKey.PublicKey()
		if err != nil {
			t.Fatal(err)
		}
		leafDER, err := composite.CreateCertificateFromIssuer(&x509.Certificate{
			SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "subject"},
			NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
			KeyUsage:    x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}, root, leafPublic, rootKey, limits)
		if err != nil {
			t.Fatal(err)
		}
		alg, err := CompositeSignatureAlgorithm(profile)
		if err != nil {
			t.Fatal(err)
		}
		options := new(gojose.SignerOptions).WithHeader(gojose.HeaderKey(X5cInsecureKey), []string{
			base64.StdEncoding.EncodeToString(leafDER),
			base64.StdEncoding.EncodeToString(rootDER),
		})
		signer, err := gojose.NewSigner(gojose.SigningKey{
			Algorithm: alg, Key: compositeTestSigner{key: leafKey, alg: alg},
		}, options)
		if err != nil {
			t.Fatal(err)
		}
		signed, err := signer.Sign([]byte(`{"sub":"subject"}`))
		if err != nil {
			t.Fatal(err)
		}
		token, err := signed.CompactSerialize()
		if err != nil {
			t.Fatal(err)
		}
		confused := composite.MLDSA87Ed448
		wrongAlg, err := CompositeSignatureAlgorithm(confused)
		if err != nil {
			t.Fatal(err)
		}
		// The signature is genuine but the protected algorithm names a
		// different subject key. The x5c binding must reject it.
		confusingSigner, err := gojose.NewSigner(gojose.SigningKey{
			Algorithm: wrongAlg, Key: compositeTestSigner{key: leafKey, alg: wrongAlg},
		}, options)
		if err != nil {
			t.Fatal(err)
		}
		wrongSigned, err := confusingSigner.Sign([]byte(`{"sub":"subject"}`))
		if err != nil {
			t.Fatal(err)
		}
		wrongToken, err := wrongSigned.CompactSerialize()
		if err != nil {
			t.Fatal(err)
		}
		pathOptions := composite.ChainOptions{
			DERLimits: limits, MaxCertificates: 2, MaxCRLs: 1,
			MaxPolicyWork: 1000, MaxNameWork: 1000,
		}
		var claims Claims
		if _, err := ParseCompositeX5cInsecure(wrongToken, profile, [][]byte{rootDER}, pathOptions, &claims); err == nil {
			t.Fatal("authenticated token with mismatched algorithm accepted")
		}
		leaf, err := ParseCompositeX5cInsecure(token, profile,
			[][]byte{rootDER}, pathOptions, &claims)
		if err != nil || claims.Subject != "subject" ||
			!bytes.Equal(leaf.RawDER(), leafDER) {
			t.Fatalf("verified composite token %v: %v", profile, err)
		}
		if profile == composite.MLDSA44Ed25519 {
			if _, err := ParseCompositeX5cInsecureWithLimit(token, profile,
				[][]byte{rootDER}, pathOptions, &claims, int64(len(token))); err != nil {
				t.Fatalf("token at configured limit was rejected: %v", err)
			}
			if _, err := ParseCompositeX5cInsecureWithLimit(token, profile,
				[][]byte{rootDER}, pathOptions, &claims, int64(len(token)-1)); err == nil ||
				err.Error() != "composite renewal token is too large" {
				t.Fatalf("configured token size guard failed: %v", err)
			}
			atLimit := compositeTokenAtSize(t, token, MaxCompositeX5cTokenSize)
			if _, err := ParseCompositeX5cInsecure(atLimit, profile,
				[][]byte{rootDER}, pathOptions, &claims); err == nil ||
				err.Error() != "composite renewal token signature is invalid" {
				t.Fatalf("token at size limit did not reach signature verification: %v", err)
			}
			overLimit := compositeTokenAtSize(t, token, MaxCompositeX5cTokenSize+1)
			if _, err := ParseCompositeX5cInsecure(overLimit, profile,
				[][]byte{rootDER}, pathOptions, &claims); err == nil ||
				err.Error() != "composite renewal token is too large" {
				t.Fatalf("oversized compact token did not hit size guard: %v", err)
			}
		}
		if _, err := ParseCompositeX5cInsecure(token, profile,
			[][]byte{leafDER}, pathOptions, &claims); err == nil {
			t.Fatal("untrusted composite root accepted")
		}
		wrong := composite.MLDSA44Ed25519
		if wrong == profile {
			wrong = composite.MLDSA65P256
		}
		if _, err := ParseCompositeX5cInsecure(token, wrong,
			[][]byte{rootDER}, pathOptions, &claims); err == nil {
			t.Fatal("wrong composite token profile accepted")
		}
		otherKey, err := composite.Generate(profile)
		if err != nil {
			t.Fatal(err)
		}
		otherPublic, err := otherKey.PublicKey()
		if err != nil {
			t.Fatal(err)
		}
		otherDER, err := composite.CreateCertificateFromIssuer(&x509.Certificate{
			SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "other"},
			NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
			KeyUsage:    x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}, root, otherPublic, rootKey, limits)
		if err != nil {
			t.Fatal(err)
		}
		mismatchedSigner, err := gojose.NewSigner(gojose.SigningKey{
			Algorithm: alg, Key: compositeTestSigner{key: leafKey, alg: alg},
		}, new(gojose.SignerOptions).WithHeader(
			gojose.HeaderKey(X5cInsecureKey),
			[]string{base64.StdEncoding.EncodeToString(otherDER),
				base64.StdEncoding.EncodeToString(rootDER)},
		))
		if err != nil {
			t.Fatal(err)
		}
		mismatchedSigned, err := mismatchedSigner.Sign([]byte(`{"sub":"other"}`))
		if err != nil {
			t.Fatal(err)
		}
		mismatchedToken, err := mismatchedSigned.CompactSerialize()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseCompositeX5cInsecure(mismatchedToken, profile,
			[][]byte{rootDER}, pathOptions, &claims); err == nil ||
			err.Error() != "composite renewal token signature is invalid" {
			t.Fatalf("x5c key substitution was not rejected by signature: %v", err)
		}
		parts := strings.Split(token, ".")
		if len(parts) != 3 || len(parts[2]) == 0 {
			t.Fatal("compact signature is absent")
		}
		modified := []byte(parts[2])
		if modified[0] == 'A' {
			modified[0] = 'B'
		} else {
			modified[0] = 'A'
		}
		parts[2] = string(modified)
		if _, err := ParseCompositeX5cInsecure(strings.Join(parts, "."), profile,
			[][]byte{rootDER}, pathOptions, &claims); err == nil {
			t.Fatal("tampered composite token accepted")
		}
	}
}
