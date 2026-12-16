package composite

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func TestCertificateUniqueIDsRemainVisible(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	key, err := Generate(MLDSA44Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	public, err := key.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	template := policyTestCertificate(time.Now().UTC().Truncate(time.Second))
	der, err := CreateCertificate(template, nil, public, key, testDERLimits)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseCertificate(der, testDERLimits)
	if err != nil {
		t.Fatal(err)
	}
	fields, err := splitSequence(parsed.TBS())
	if err != nil {
		t.Fatal(err)
	}
	parts := make([][]byte, 0, len(fields)+2)
	for _, field := range fields[:7] {
		parts = append(parts, field.full)
	}
	issuerID := []byte{0x81, 0x02, 0x00, 0x80}
	subjectID := []byte{0x82, 0x02, 0x00, 0x40}
	parts = append(parts, issuerID, subjectID)
	for _, field := range fields[7:] {
		parts = append(parts, field.full)
	}
	tbs, err := boundedSequence(testDERLimits, parts...)
	if err != nil {
		t.Fatal(err)
	}
	withIDs, err := MarshalCertificate(tbs, key, testDERLimits)
	if err != nil {
		t.Fatal(err)
	}
	object, err := ParseCertificate(withIDs, testDERLimits)
	if err != nil || object.VerifySignature(public) != nil {
		t.Fatalf("parse or verify: %v", err)
	}
	if !bytes.Equal(object.IssuerUniqueIDDER(), issuerID) ||
		!bytes.Equal(object.SubjectUniqueIDDER(), subjectID) {
		t.Fatal("signed unique IDs lost")
	}
	copyID := object.IssuerUniqueIDDER()
	copyID[3] ^= 0xff
	if !bytes.Equal(object.IssuerUniqueIDDER(), issuerID) {
		t.Fatal("unique ID accessor leaked mutable state")
	}
	if _, err := object.Metadata(); !errors.Is(err, ErrDER) {
		t.Fatalf("partial Go metadata accepted: %v", err)
	}
}

func TestSignedEnvelopeElementAndDepthPreflight(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	key, err := Generate(MLDSA44Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	public, err := key.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	certDER, err := CreateCertificate(policyTestCertificate(now), nil, public, key, testDERLimits)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := CreateCertificateRequest(&x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "leaf"},
	}, key, testDERLimits)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatal(err)
	}
	crlDER, err := CreateRevocationList(&x509.RevocationList{
		Number: big.NewInt(1), ThisUpdate: now, NextUpdate: now.Add(time.Hour),
	}, issuer, key, testDERLimits)
	if err != nil {
		t.Fatal(err)
	}
	for name, der := range map[string][]byte{"CSR": csrDER, "certificate": certDER, "CRL": crlDER} {
		t.Run(name, func(t *testing.T) {
			signed, err := parseSignedDER(der, testDERLimits)
			if err != nil {
				t.Fatal(err)
			}
			badKey := *key
			badKey.pq = nil
			if _, err := signTBS(signed.TBS(), &badKey, testDERLimits); !errors.Is(err, ErrKey) {
				t.Fatalf("invalid signing key did not reach key validation: %v", err)
			}
			elements := testDERLimits
			for count := 1; count <= testDERLimits.MaxElements; count++ {
				elements.MaxElements = count
				if validateDER(signed.TBS(), elements) == nil {
					break
				}
			}
			if _, err := signTBS(signed.TBS(), key, elements); !errors.Is(err, ErrDER) {
				t.Fatalf("envelope element overflow accepted: %v", err)
			}
			if _, err := signTBS(signed.TBS(), &badKey, elements); !errors.Is(err, ErrDER) {
				t.Fatalf("envelope element refusal occurred after key use: %v", err)
			}
			depth := testDERLimits
			for count := 1; count <= testDERLimits.MaxDepth; count++ {
				depth.MaxDepth = count
				if validateDER(signed.TBS(), depth) == nil {
					break
				}
			}
			if _, err := signTBS(signed.TBS(), key, depth); !errors.Is(err, ErrDER) {
				t.Fatalf("envelope depth overflow accepted: %v", err)
			}
			if _, err := signTBS(signed.TBS(), &badKey, depth); !errors.Is(err, ErrDER) {
				t.Fatalf("envelope depth refusal occurred after key use: %v", err)
			}
		})
	}
}

func TestConstructorLargeTemplatesAndOIDAlias(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	key, err := Generate(MLDSA44Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	public, err := key.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	issuerDER, err := CreateCertificate(policyTestCertificate(now), nil, public, key, testDERLimits)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := x509.ParseCertificate(issuerDER)
	if err != nil {
		t.Fatal(err)
	}
	limits := testDERLimits
	limits.MaxBytes = 16 << 10
	cert := policyTestCertificate(now)
	cert.Subject.CommonName = strings.Repeat("x", 1<<20)
	if _, err := CreateCertificate(cert, nil, public, key, limits); !errors.Is(err, ErrDER) {
		t.Fatalf("large certificate name: %v", err)
	}
	crl := &x509.RevocationList{
		Number: big.NewInt(1), ThisUpdate: now, NextUpdate: now.Add(time.Hour),
		ExtraExtensions: []pkix.Extension{{
			Id: asn1.ObjectIdentifier{1, 2, 3, 4}, Value: bytes.Repeat([]byte{0}, 1<<20),
		}},
	}
	if _, err := CreateRevocationList(crl, issuer, key, limits); !errors.Is(err, ErrDER) {
		t.Fatalf("large CRL extension: %v", err)
	}
	shared := make(asn1.ObjectIdentifier, 2000)
	shared[0], shared[1] = 1, 2
	for i := 2; i < len(shared); i++ {
		shared[i] = 1
	}
	cert = policyTestCertificate(now)
	for i := 0; i < 100; i++ {
		cert.UnknownExtKeyUsage = append(cert.UnknownExtKeyUsage, shared)
	}
	if _, err := CreateCertificate(cert, nil, public, key, limits); !errors.Is(err, ErrDER) {
		t.Fatalf("aliased EKUs exceed preflight budget: %v", err)
	}
}

func TestECDSASignedOutputBounds(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	for _, profile := range []Profile{MLDSA65P256, MLDSA87P384} {
		objects, key := testCompositeObjects(t, profile)
		for index, object := range objects[2:] {
			t.Run(fmt.Sprintf("profile%d-format%d", profile, index), func(t *testing.T) {
				signed, err := parseSignedDER(object, testDERLimits)
				if err != nil {
					t.Fatal(err)
				}
				algorithm, err := algorithmDER(profile)
				if err != nil {
					t.Fatal(err)
				}
				spec, err := profile.spec()
				if err != nil {
					t.Fatal(err)
				}
				minBits := derTLVSize(1 + spec.sigSize + 8)
				minimum := derTLVSize(len(signed.tbs) + len(algorithm) + minBits)
				limit := testDERLimits
				limit.MaxBytes = minimum - 1
				if _, err := signTBS(signed.tbs, key, limit); !errors.Is(err, ErrDER) {
					t.Fatalf("below-minimum output bound accepted: %v", err)
				}
				limit.MaxBytes = len(object) + 16
				result, err := signTBS(signed.tbs, key, limit)
				if err != nil || validateDER(result, limit) != nil {
					t.Fatalf("bounded output refused: %v", err)
				}
			})
		}
	}
}

func TestECDSAConstructorOutputBounds(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	for _, profile := range []Profile{MLDSA65P256, MLDSA87P384} {
		t.Run(fmt.Sprint(profile), func(t *testing.T) {
			key, err := Generate(profile)
			if err != nil {
				t.Fatal(err)
			}
			public, err := key.PublicKey()
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC().Truncate(time.Second)
			certTemplate := policyTestCertificate(now)
			certDER, err := CreateCertificate(certTemplate, nil, public, key, testDERLimits)
			if err != nil {
				t.Fatal(err)
			}
			issuer, err := x509.ParseCertificate(certDER)
			if err != nil {
				t.Fatal(err)
			}
			csrTemplate := &x509.CertificateRequest{Subject: pkix.Name{CommonName: "leaf"}}
			csrDER, err := CreateCertificateRequest(csrTemplate, key, testDERLimits)
			if err != nil {
				t.Fatal(err)
			}
			crlTemplate := &x509.RevocationList{
				Number: big.NewInt(1), ThisUpdate: now, NextUpdate: now.Add(time.Hour),
			}
			crlDER, err := CreateRevocationList(crlTemplate, issuer, key, testDERLimits)
			if err != nil {
				t.Fatal(err)
			}
			cases := []struct {
				name string
				der  []byte
				make func(DERLimits) ([]byte, error)
			}{
				{
					"CSR", csrDER,
					func(l DERLimits) ([]byte, error) {
						return CreateCertificateRequest(csrTemplate, key, l)
					},
				},
				{
					"certificate", certDER,
					func(l DERLimits) ([]byte, error) {
						return CreateCertificate(certTemplate, nil, public, key, l)
					},
				},
				{
					"CRL", crlDER,
					func(l DERLimits) ([]byte, error) {
						return CreateRevocationList(crlTemplate, issuer, key, l)
					},
				},
			}
			algorithm, err := algorithmDER(profile)
			if err != nil {
				t.Fatal(err)
			}
			spec, err := profile.spec()
			if err != nil {
				t.Fatal(err)
			}
			for _, item := range cases {
				t.Run(item.name, func(t *testing.T) {
					signed, err := parseSignedDER(item.der, testDERLimits)
					if err != nil {
						t.Fatal(err)
					}
					minimum := derTLVSize(len(signed.tbs) + len(algorithm) +
						derTLVSize(1+spec.sigSize+8))
					limit := testDERLimits
					limit.MaxBytes = minimum - 1
					if _, err := item.make(limit); !errors.Is(err, ErrDER) {
						t.Fatalf("below-minimum output accepted: %v", err)
					}
					limit.MaxBytes = len(item.der) + 16
					if _, err := item.make(limit); err != nil {
						t.Fatalf("bounded output refused: %v", err)
					}
				})
			}
		})
	}
}
