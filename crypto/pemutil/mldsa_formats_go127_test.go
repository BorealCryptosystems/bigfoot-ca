//go:build go1.27

package pemutil_test

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/keyutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"
)

func TestMLDSAPKCS8ThreeForms(t *testing.T) {
	for _, level := range []string{"44", "65", "87"} {
		t.Run(level, func(t *testing.T) {
			seed := make([]byte, mldsa.PrivateKeySize)
			if _, err := rand.Read(seed); err != nil {
				t.Fatal(err)
			}
			params, oid, expanded := testKeyMaterial(t, level, seed)
			expected, err := mldsa.NewPrivateKey(params, seed)
			if err != nil {
				t.Fatal(err)
			}
			seedDER, err := x509.MarshalPKCS8PrivateKey(expected)
			if err != nil {
				t.Fatal(err)
			}
			var seedInfo struct {
				Version    int
				Algorithm  pkix.AlgorithmIdentifier
				PrivateKey []byte
			}
			if _, err := asn1.Unmarshal(seedDER, &seedInfo); err != nil {
				t.Fatal(err)
			}
			expandedChoice, err := asn1.Marshal(expanded)
			if err != nil {
				t.Fatal(err)
			}
			bothChoice, err := asn1.Marshal(struct {
				Seed     []byte
				Expanded []byte
			}{seed, expanded})
			if err != nil {
				t.Fatal(err)
			}
			for _, form := range []struct {
				name string
				der  []byte
			}{
				{"seed", seedDER},
				{"expandedKey", encodeMLDSAPKCS8(t, oid, expandedChoice, 0, nil)},
				{"both", encodeMLDSAPKCS8(t, oid, bothChoice, 0, nil)},
			} {
				t.Run(form.name, func(t *testing.T) {
					checkImportedMLDSA(t, form.der, expected.PublicKey())
					block := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: form.der})
					imported, err := pemutil.Parse(block)
					if err != nil {
						t.Fatal(err)
					}
					signer, ok := imported.(crypto.Signer)
					if !ok {
						t.Fatalf("import returned %T, not a signer", imported)
					}
					checkImportedMLDSAObjects(t, signer)
					exported, err := pemutil.Serialize(imported)
					if err != nil {
						t.Fatal(err)
					}
					checkImportedMLDSA(t, exported.Bytes, expected.PublicKey())
					password := make([]byte, 32)
					if _, err := rand.Read(password); err != nil {
						t.Fatal(err)
					}
					encrypted, err := pemutil.EncryptPKCS8PrivateKey(rand.Reader, form.der, password, pemutil.DefaultEncCipher)
					if err != nil {
						t.Fatal(err)
					}
					decrypted, err := pemutil.Parse(pem.EncodeToMemory(encrypted), pemutil.WithPassword(password))
					if err != nil {
						t.Fatal(err)
					}
					decryptedSigner, ok := decrypted.(crypto.Signer)
					if !ok {
						t.Fatalf("decrypted key returned %T, not a signer", decrypted)
					}
					if !expected.PublicKey().Equal(decryptedSigner.Public()) {
						t.Fatal("decrypted key changed its public key")
					}
					message := []byte("encrypted PKCS#8 ML-DSA round trip")
					signature, err := decryptedSigner.Sign(rand.Reader, message, crypto.Hash(0))
					if err != nil || mldsa.Verify(expected.PublicKey(), message, signature, nil) != nil {
						t.Fatalf("decrypted key cannot sign: %v", err)
					}
					wrong := bytes.Clone(password)
					wrong[0] ^= 1
					if _, err := pemutil.Parse(pem.EncodeToMemory(encrypted), pemutil.WithPassword(wrong)); err == nil {
						t.Fatal("encrypted key accepted wrong password")
					}
				})
			}
			t.Run("both-inconsistent", func(t *testing.T) {
				changed := bytes.Clone(expanded)
				changed[len(changed)-1] ^= 1
				choice, err := asn1.Marshal(struct {
					Seed     []byte
					Expanded []byte
				}{seed, changed})
				if err != nil {
					t.Fatal(err)
				}
				requireMLDSARefusal(t, encodeMLDSAPKCS8(t, oid, choice, 0, nil))
			})
			public := expected.PublicKey().Bytes()
			t.Run("optional-public-key", func(t *testing.T) {
				for _, choice := range [][]byte{seedInfo.PrivateKey, expandedChoice, bothChoice} {
					checkImportedMLDSA(t, encodeMLDSAPKCS8(t, oid, choice, 1, public), expected.PublicKey())
					changed := bytes.Clone(public)
					changed[len(changed)-1] ^= 1
					requireMLDSARefusal(t, encodeMLDSAPKCS8(t, oid, choice, 1, changed))
				}
			})
			t.Run("bad-version", func(t *testing.T) {
				requireMLDSARefusal(t, encodeMLDSAPKCS8(t, oid, expandedChoice, 1, nil))
			})
			t.Run("wrong-oid", func(t *testing.T) {
				otherOID := asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}
				if level == "44" {
					otherOID[len(otherOID)-1] = 18
				}
				requireMLDSARefusal(t, encodeMLDSAPKCS8(t, otherOID, expandedChoice, 0, nil))
			})
			t.Run("truncated-expanded", func(t *testing.T) {
				short, err := asn1.Marshal(expanded[:len(expanded)-1])
				if err != nil {
					t.Fatal(err)
				}
				requireMLDSARefusal(t, encodeMLDSAPKCS8(t, oid, short, 0, nil))
			})
			t.Run("suffix", func(t *testing.T) {
				requireMLDSARefusal(t, append(encodeMLDSAPKCS8(t, oid, expandedChoice, 0, nil), 0))
			})
		})
	}
}

func checkImportedMLDSAObjects(t *testing.T, signer crypto.Signer) {
	t.Helper()
	now := time.Date(2026, time.December, 2, 12, 0, 0, 0, time.UTC)
	request, err := x509util.CreateCertificateRequest("imported.example", []string{"imported.example"}, signer)
	if err != nil || request.CheckSignature() != nil {
		t.Fatalf("imported key CSR: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(101), Subject: pkix.Name{CommonName: "imported CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	ca, err := x509util.CreateCertificate(template, template, signer.Public(), signer)
	if err != nil || ca.CheckSignatureFrom(ca) != nil {
		t.Fatalf("imported key certificate: %v", err)
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(1), ThisUpdate: now, NextUpdate: now.Add(time.Hour),
	}, ca, signer)
	if err != nil {
		t.Fatal(err)
	}
	crl, err := x509util.ParseRevocationList(der)
	if err != nil || crl.CheckSignatureFrom(ca) != nil {
		t.Fatalf("imported key CRL: %v", err)
	}
}

func TestMLDSAPKCS8MalformedEnvelope(t *testing.T) {
	seed := make([]byte, mldsa.PrivateKeySize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	params, oid, expanded := testKeyMaterial(t, "44", seed)
	expected, err := mldsa.NewPrivateKey(params, seed)
	if err != nil {
		t.Fatal(err)
	}
	seedDER, err := x509.MarshalPKCS8PrivateKey(expected)
	if err != nil {
		t.Fatal(err)
	}
	var seedEnvelope struct {
		Version    int
		Algorithm  pkix.AlgorithmIdentifier
		PrivateKey []byte
	}
	if _, err := asn1.Unmarshal(seedDER, &seedEnvelope); err != nil {
		t.Fatal(err)
	}
	seedChoice := seedEnvelope.PrivateKey
	expandedChoice, err := asn1.Marshal(expanded)
	if err != nil {
		t.Fatal(err)
	}
	oidDER, err := asn1.Marshal(oid)
	if err != nil {
		t.Fatal(err)
	}
	algorithm := wrapASN1(t, asn1.TagSequence, oidDER)
	algorithmWithNull := wrapASN1(t, asn1.TagSequence, append(bytes.Clone(oidDER), 0x05, 0x00))
	algorithmWithExtra := wrapASN1(t, asn1.TagSequence, append(bytes.Clone(oidDER), oidDER...))
	public := expected.PublicKey().Bytes()
	publicField, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1,
		Bytes: append([]byte{0}, public...)})
	if err != nil {
		t.Fatal(err)
	}
	badAttributes, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0,
		IsCompound: true, Bytes: []byte{0x05, 0x00}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name      string
		version   int
		algorithm []byte
		choice    []byte
		trailing  []byte
	}{
		{"null-parameter", 0, algorithmWithNull, expandedChoice, nil},
		{"extra-algorithm-field", 0, algorithmWithExtra, expandedChoice, nil},
		{"null-parameter-seed", 0, algorithmWithNull, seedChoice, nil},
		{"outer-field", 0, algorithm, expandedChoice, []byte{0x05, 0x00}},
		{"duplicate-public-field", 1, algorithm, expandedChoice, append(bytes.Clone(publicField), publicField...)},
		{"version-two", 2, algorithm, expandedChoice, nil},
		{"wrong-optional-tag", 0, algorithm, expandedChoice, []byte{0x82, 0x00}},
		{"malformed-attributes", 0, algorithm, expandedChoice, badAttributes},
	} {
		t.Run(tc.name, func(t *testing.T) {
			requireMLDSARefusal(t, encodePKCS8Fields(t, tc.version, tc.algorithm, tc.choice, tc.trailing))
		})
	}
	validAttributeOID, err := asn1.Marshal(asn1.ObjectIdentifier{1, 2, 3, 4})
	if err != nil {
		t.Fatal(err)
	}
	validAttributeValue, err := asn1.Marshal("attribute")
	if err != nil {
		t.Fatal(err)
	}
	validAttribute := wrapASN1(t, asn1.TagSequence, append(validAttributeOID,
		wrapASN1(t, asn1.TagSet, validAttributeValue)...))
	validAttributes, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific,
		Tag: 0, IsCompound: true, Bytes: validAttribute})
	if err != nil {
		t.Fatal(err)
	}
	checkImportedMLDSA(t, encodePKCS8Fields(t, 0, algorithm, expandedChoice, validAttributes), expected.PublicKey())
}

func encodePKCS8Fields(t *testing.T, version int, algorithm, choice, trailing []byte) []byte {
	t.Helper()
	versionDER, err := asn1.Marshal(version)
	if err != nil {
		t.Fatal(err)
	}
	privateDER, err := asn1.Marshal(choice)
	if err != nil {
		t.Fatal(err)
	}
	fields := append(append(append(versionDER, algorithm...), privateDER...), trailing...)
	return wrapASN1(t, asn1.TagSequence, fields)
}

func wrapASN1(t *testing.T, tag int, encoded []byte) []byte {
	t.Helper()
	der, err := asn1.Marshal(asn1.RawValue{Tag: tag, IsCompound: true, Bytes: encoded})
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func testKeyMaterial(t *testing.T, level string, seed []byte) (mldsa.Parameters, asn1.ObjectIdentifier, []byte) {
	t.Helper()
	var fixed [mldsa.PrivateKeySize]byte
	copy(fixed[:], seed)
	baseOID := asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}
	switch level {
	case "44":
		_, key := mldsa44.NewKeyFromSeed(&fixed)
		return mldsa.MLDSA44(), baseOID, key.Bytes()
	case "65":
		baseOID[len(baseOID)-1] = 18
		_, key := mldsa65.NewKeyFromSeed(&fixed)
		return mldsa.MLDSA65(), baseOID, key.Bytes()
	case "87":
		baseOID[len(baseOID)-1] = 19
		_, key := mldsa87.NewKeyFromSeed(&fixed)
		return mldsa.MLDSA87(), baseOID, key.Bytes()
	default:
		t.Fatal("unknown level")
		return mldsa.Parameters{}, nil, nil
	}
}

func encodeMLDSAPKCS8(t *testing.T, oid asn1.ObjectIdentifier, choice []byte, version int, public []byte) []byte {
	t.Helper()
	fields := []any{version, pkix.AlgorithmIdentifier{Algorithm: oid}, choice}
	var encoded []byte
	for _, field := range fields {
		part, err := asn1.Marshal(field)
		if err != nil {
			t.Fatal(err)
		}
		encoded = append(encoded, part...)
	}
	if public != nil {
		part, err := asn1.Marshal(asn1.RawValue{
			Class: asn1.ClassContextSpecific, Tag: 1,
			Bytes: append([]byte{0}, public...),
		})
		if err != nil {
			t.Fatal(err)
		}
		encoded = append(encoded, part...)
	}
	result, err := asn1.Marshal(asn1.RawValue{Tag: asn1.TagSequence, IsCompound: true, Bytes: encoded})
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func checkImportedMLDSA(t *testing.T, der []byte, expected *mldsa.PublicKey) {
	t.Helper()
	parsed, err := mldsa.ParsePKCS8PrivateKey(der)
	if err != nil {
		t.Fatal(err)
	}
	signer, ok := parsed.(crypto.Signer)
	if !ok || !keyutil.Equal(expected, signer.Public()) {
		t.Fatal("imported signer public key mismatch")
	}
	message := []byte("bigfoot-ca PKCS#8 test message")
	signature, err := signer.Sign(rand.Reader, message, crypto.Hash(0))
	if err != nil || mldsa.Verify(expected, message, signature, nil) != nil {
		t.Fatal("imported signer could not sign")
	}
}

func requireMLDSARefusal(t *testing.T, der []byte) {
	t.Helper()
	if _, err := mldsa.ParsePKCS8PrivateKey(der); err == nil {
		t.Fatal("invalid ML-DSA PKCS#8 key accepted")
	}
	if _, err := pemutil.Parse(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})); err == nil {
		t.Fatal("invalid ML-DSA PEM key accepted")
	}
}
