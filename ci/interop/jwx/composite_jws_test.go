package interop

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	bigfootjose "github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	gojose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	compsig "github.com/jwx-go/compsig/v4"
	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jws"
)

type bigfootSigner struct {
	key *composite.PrivateKey
	alg gojose.SignatureAlgorithm
}

func (s bigfootSigner) Public() *gojose.JSONWebKey { return nil }
func (s bigfootSigner) Algs() []gojose.SignatureAlgorithm {
	return []gojose.SignatureAlgorithm{s.alg}
}
func (s bigfootSigner) SignPayload(payload []byte, alg gojose.SignatureAlgorithm) ([]byte, error) {
	if alg != s.alg {
		return nil, errors.New("unexpected JOSE algorithm")
	}
	return s.key.Sign(payload, nil)
}

type bigfootVerifier struct {
	key *composite.PublicKey
	alg gojose.SignatureAlgorithm
}

func (v bigfootVerifier) Public() *gojose.JSONWebKey { return nil }
func (v bigfootVerifier) Algs() []gojose.SignatureAlgorithm {
	return []gojose.SignatureAlgorithm{v.alg}
}
func (v bigfootVerifier) VerifyPayload(payload, signature []byte, alg gojose.SignatureAlgorithm) error {
	if alg != v.alg {
		return errors.New("unexpected JOSE algorithm")
	}
	return composite.Verify(v.key, payload, signature, nil)
}

func tamperSignature(t *testing.T, compact string) string {
	t.Helper()
	parts := strings.Split(compact, ".")
	if len(parts) != 3 {
		t.Fatal("invalid compact JWS")
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(signature) == 0 {
		t.Fatalf("decode signature: %v", err)
	}
	signature[0] ^= 1
	parts[2] = base64.RawURLEncoding.EncodeToString(signature)
	return strings.Join(parts, ".")
}

func TestCompositeJWSIndependentPeer(t *testing.T) {
	profiles := []struct {
		profile composite.Profile
		alg     jwa.SignatureAlgorithm
	}{
		{composite.MLDSA44Ed25519, compsig.MLDSA44Ed25519()},
		{composite.MLDSA65P256, compsig.MLDSA65ES256()},
		{composite.MLDSA87P384, compsig.MLDSA87ES384()},
	}
	payload := []byte(`{"sub":"subject.example.invalid","operation":"renew"}`)
	for _, item := range profiles {
		name, _ := item.profile.Name()
		t.Run(name, func(t *testing.T) {
			alg, err := bigfootjose.CompositeSignatureAlgorithm(item.profile)
			if err != nil || string(alg) != item.alg.String() {
				t.Fatalf("algorithm mapping: %s, %v", alg, err)
			}
			key, err := composite.Generate(item.profile)
			if err != nil {
				t.Fatal(err)
			}
			public, err := key.PublicKey()
			if err != nil {
				t.Fatal(err)
			}
			externalPublic, err := compsig.NewPublicKey(item.alg, public.Bytes())
			if err != nil {
				t.Fatal(err)
			}
			signer, err := gojose.NewSigner(gojose.SigningKey{
				Algorithm: gojose.SignatureAlgorithm(alg), Key: bigfootSigner{key: key, alg: gojose.SignatureAlgorithm(alg)},
			}, new(gojose.SignerOptions).WithType("JWT"))
			if err != nil {
				t.Fatal(err)
			}
			signed, err := signer.Sign(payload)
			if err != nil {
				t.Fatal(err)
			}
			compact, err := signed.CompactSerialize()
			if err != nil {
				t.Fatal(err)
			}
			verified, err := jws.Verify([]byte(compact), jws.WithKey(item.alg, externalPublic))
			if err != nil || !bytes.Equal(verified, payload) {
				t.Fatalf("external verification of bigfoot JWS: %v", err)
			}
			if _, err := jws.Verify([]byte(tamperSignature(t, compact)),
				jws.WithKey(item.alg, externalPublic)); err == nil {
				t.Fatal("external peer accepted altered bigfoot signature")
			}

			externalKey, err := compsig.GenerateKey(item.alg)
			if err != nil {
				t.Fatal(err)
			}
			externalRaw, err := externalKey.Public().Bytes()
			if err != nil {
				t.Fatal(err)
			}
			bigfootPublic, err := composite.ParsePublicKey(item.profile, externalRaw)
			if err != nil {
				t.Fatal(err)
			}
			externalToken, err := jws.Sign(payload, jws.WithKey(item.alg, externalKey))
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := jwt.ParseSigned(string(externalToken),
				[]gojose.SignatureAlgorithm{gojose.SignatureAlgorithm(alg)})
			if err != nil {
				t.Fatal(err)
			}
			var claims map[string]any
			verifier := bigfootVerifier{key: bigfootPublic, alg: gojose.SignatureAlgorithm(alg)}
			if err := parsed.Claims(verifier, &claims); err != nil || claims["operation"] != "renew" {
				t.Fatalf("bigfoot verification of external JWS: %v", err)
			}
			altered, err := jwt.ParseSigned(tamperSignature(t, string(externalToken)),
				[]gojose.SignatureAlgorithm{gojose.SignatureAlgorithm(alg)})
			if err != nil {
				t.Fatal(err)
			}
			if err := altered.Claims(verifier, &claims); err == nil {
				t.Fatal("bigfoot accepted altered external signature")
			}
			testExternalX5c(t, item.profile, item.alg)
		})
	}
}

func testExternalX5c(t *testing.T, profile composite.Profile, alg jwa.SignatureAlgorithm) {
	t.Helper()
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
	privateDER, err := composite.MarshalPKCS8PrivateKey(leafKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(privateDER)
	var privateInfo struct {
		Version    int
		Algorithm  pkix.AlgorithmIdentifier
		PrivateKey []byte
	}
	rest, err := asn1.Unmarshal(privateDER, &privateInfo)
	if err != nil || len(rest) != 0 {
		t.Fatalf("extract composite private key: %v", err)
	}
	defer clear(privateInfo.PrivateKey)
	externalLeafKey, err := compsig.NewPrivateKey(alg, privateInfo.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	externalPublic, err := externalLeafKey.Public().Bytes()
	if err != nil || !bytes.Equal(externalPublic, leafPublic.Bytes()) {
		t.Fatalf("external key does not match certificate: %v", err)
	}
	headers := jws.NewHeaders()
	if err := headers.Set("x5cInsecure", []string{
		base64.StdEncoding.EncodeToString(leafDER),
		base64.StdEncoding.EncodeToString(rootDER),
	}); err != nil {
		t.Fatal(err)
	}
	token, err := jws.Sign([]byte(`{"sub":"subject"}`),
		jws.WithKey(alg, externalLeafKey, jws.WithProtectedHeaders(headers)))
	if err != nil {
		t.Fatal(err)
	}
	pathOptions := composite.ChainOptions{
		DERLimits: limits, MaxCertificates: 2, MaxCRLs: 1,
		MaxPolicyWork: 1000, MaxNameWork: 1000,
	}
	var claims struct {
		Subject string `json:"sub"`
	}
	parsedLeaf, err := bigfootjose.ParseCompositeX5cInsecure(
		string(token), profile, [][]byte{rootDER}, pathOptions, &claims)
	if err != nil || claims.Subject != "subject" ||
		!bytes.Equal(parsedLeaf.RawDER(), leafDER) {
		t.Fatalf("bigfoot x5c verifier rejected external JWS: %v", err)
	}
	if _, err := bigfootjose.ParseCompositeX5cInsecure(
		tamperSignature(t, string(token)), profile,
		[][]byte{rootDER}, pathOptions, &claims); err == nil {
		t.Fatal("bigfoot x5c verifier accepted altered external JWS")
	}
}
