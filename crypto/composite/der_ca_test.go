package composite

import (
	"bytes"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func TestCreateIssuedCertificateAndCRL(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	for _, profile := range []Profile{MLDSA44Ed25519, MLDSA65P256, MLDSA87P384} {
		t.Run(profileName(profile), func(t *testing.T) {
			rootKey, err := Generate(profile)
			if err != nil {
				t.Fatal(err)
			}
			rootPublic, err := rootKey.PublicKey()
			if err != nil {
				t.Fatal(err)
			}
			leafKey, err := Generate(profile)
			if err != nil {
				t.Fatal(err)
			}
			leafPublic, err := leafKey.PublicKey()
			if err != nil {
				t.Fatal(err)
			}
			wrongKey, err := Generate(profile)
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC().Truncate(time.Second)
			rootDER, err := CreateCertificate(&x509.Certificate{
				SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "composite root"},
				NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
				IsCA: true, BasicConstraintsValid: true,
				KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			}, nil, rootPublic, rootKey, testDERLimits)
			if err != nil {
				t.Fatal(err)
			}
			root, err := ParseCertificate(rootDER, testDERLimits)
			if err != nil {
				t.Fatal(err)
			}
			rootMetadata, err := root.Metadata()
			if err != nil {
				t.Fatal(err)
			}
			if len(rootMetadata.SubjectKeyId) == 0 {
				t.Fatal("root subject key identifier is empty")
			}
			expectedSKI := sha256.Sum256(rootPublic.Bytes())
			if !bytes.Equal(rootMetadata.SubjectKeyId, expectedSKI[:20]) {
				t.Fatal("root subject key identifier does not derive from composite key")
			}
			leafTemplate := &x509.Certificate{
				SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "composite leaf"},
				NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
				KeyUsage: x509.KeyUsageDigitalSignature,
			}
			leafDER, err := CreateCertificate(leafTemplate, rootMetadata, leafPublic, rootKey, testDERLimits)
			if err != nil {
				t.Fatalf("issued certificate: %v", err)
			}
			leaf, err := ParseCertificate(leafDER, testDERLimits)
			if err != nil || leaf.VerifySignature(rootPublic) != nil {
				t.Fatalf("issued certificate verification: %v", err)
			}
			leafMetadata, err := leaf.Metadata()
			if err != nil {
				t.Fatal(err)
			}
			if len(leafMetadata.AuthorityKeyId) == 0 ||
				!bytes.Equal(leafMetadata.AuthorityKeyId, rootMetadata.SubjectKeyId) ||
				!bytes.Equal(leaf.SubjectPublicKey().Bytes(), leafPublic.Bytes()) ||
				len(leafMetadata.SubjectKeyId) != 0 {
				t.Fatal("issued certificate identity or key identifier mismatch")
			}
			if _, err := CreateCertificate(leafTemplate, rootMetadata, leafPublic, wrongKey, testDERLimits); err == nil {
				t.Fatal("accepted wrong issuer key")
			}
			if _, err := CreateCertificate(leafTemplate, nil, leafPublic, rootKey, testDERLimits); err == nil {
				t.Fatal("accepted mismatched self-signed key")
			}
			missingSPKI := *rootMetadata
			missingSPKI.RawSubjectPublicKeyInfo = nil
			if _, err := CreateCertificate(leafTemplate, &missingSPKI, leafPublic, rootKey, testDERLimits); err == nil {
				t.Fatal("accepted issuer without SPKI")
			}
			crlTemplate := &x509.RevocationList{
				Number: big.NewInt(1), ThisUpdate: now, NextUpdate: now.Add(time.Hour),
				RevokedCertificateEntries: []x509.RevocationListEntry{{
					SerialNumber: big.NewInt(2), RevocationTime: now,
				}},
			}
			crlDER, err := CreateRevocationList(crlTemplate, rootMetadata, rootKey, testDERLimits)
			if err != nil {
				t.Fatal(err)
			}
			crl, err := ParseRevocationList(crlDER, testDERLimits)
			if err != nil || crl.VerifySignature(rootPublic) != nil {
				t.Fatalf("CRL verification: %v", err)
			}
			if _, err := CreateRevocationList(crlTemplate, rootMetadata, wrongKey, testDERLimits); err == nil {
				t.Fatal("accepted CRL signed by wrong issuer key")
			}
			if _, err := CreateRevocationList(crlTemplate, &missingSPKI, rootKey, testDERLimits); err == nil {
				t.Fatal("accepted CRL issuer without SPKI")
			}
			short := DERLimits{MaxBytes: 1, MaxDepth: 32, MaxElements: 10000}
			if _, err := CreateCertificateRequest(&x509.CertificateRequest{Subject: pkix.Name{CommonName: "short"}}, leafKey, short); err == nil {
				t.Fatal("CSR creation ignored size limit")
			}
			if _, err := CreateCertificate(leafTemplate, rootMetadata, leafPublic, rootKey, short); err == nil {
				t.Fatal("certificate creation ignored size limit")
			}
			if _, err := CreateRevocationList(crlTemplate, rootMetadata, rootKey, short); err == nil {
				t.Fatal("CRL creation ignored size limit")
			}
		})
	}
}

func TestECDSASignatureComponentsAreInRange(t *testing.T) {
	for _, profile := range []Profile{MLDSA65P256, MLDSA87P384} {
		t.Run(profileName(profile), func(t *testing.T) {
			objects, _ := testCompositeObjects(t, profile)
			outer, err := splitSequence(objects[3])
			if err != nil {
				t.Fatal(err)
			}
			signature, err := parseAlignedBits(outer[2])
			if err != nil {
				t.Fatal(err)
			}
			spec, _ := profile.spec()
			for _, pair := range []struct{ R, S *big.Int }{
				{big.NewInt(0), big.NewInt(1)},
				{big.NewInt(1), big.NewInt(0)},
				{big.NewInt(1), ecdsaOrder(profile)},
			} {
				badECDSA, err := asn1.Marshal(pair)
				if err != nil {
					t.Fatal(err)
				}
				bad := append(append([]byte(nil), signature[:spec.sigSize]...), badECDSA...)
				encoded, err := sequence(outer[0].full, outer[1].full, bitString(bad))
				if err != nil {
					t.Fatal(err)
				}
				if _, err := ParseCertificate(encoded, testDERLimits); err == nil {
					t.Fatal("accepted out-of-range ECDSA component")
				}
			}
		})
	}
}

func ecdsaOrder(profile Profile) *big.Int {
	if profile == MLDSA65P256 {
		return elliptic.P256().Params().N
	}
	return elliptic.P384().Params().N
}
