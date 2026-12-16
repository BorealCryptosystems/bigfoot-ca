//go:build go1.27

package x509util_test

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/keyutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"
)

func TestMLDSAChainCSRAndCRL(t *testing.T) {
	cases := []struct {
		name          string
		signature     x509.SignatureAlgorithm
		oid           asn1.ObjectIdentifier
		publicKeySize int
		signatureSize int
	}{
		// Sizes are the independent values in FIPS 204, Table 2.
		{
			name: "ML-DSA-44", signature: x509.MLDSA44,
			oid:           asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17},
			publicKeySize: 1312, signatureSize: 2420,
		},
		{
			name: "ML-DSA-65", signature: x509.MLDSA65,
			oid:           asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18},
			publicKeySize: 1952, signatureSize: 3309,
		},
		{
			name: "ML-DSA-87", signature: x509.MLDSA87,
			oid:           asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19},
			publicKeySize: 2592, signatureSize: 4627,
		},
	}
	now := time.Date(2026, time.December, 2, 12, 0, 0, 0, time.UTC)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rootKey := generateMLDSAKey(t, tc.name)
			intermediateKey := generateMLDSAKey(t, tc.name)
			leafKey := generateMLDSAKey(t, tc.name)

			rootTemplate := &x509.Certificate{
				SerialNumber:          big.NewInt(1),
				Subject:               pkix.Name{CommonName: "root"},
				NotBefore:             now.Add(-time.Hour),
				NotAfter:              now.Add(365 * 24 * time.Hour),
				IsCA:                  true,
				BasicConstraintsValid: true,
				MaxPathLen:            1,
				KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			}
			root, err := x509util.CreateCertificate(rootTemplate, rootTemplate, rootKey.Public(), rootKey)
			if err != nil {
				t.Fatal(err)
			}
			intermediateTemplate := &x509.Certificate{
				SerialNumber:          big.NewInt(2),
				Subject:               pkix.Name{CommonName: "intermediate"},
				NotBefore:             now.Add(-time.Hour),
				NotAfter:              now.Add(180 * 24 * time.Hour),
				IsCA:                  true,
				BasicConstraintsValid: true,
				MaxPathLenZero:        true,
				KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			}
			intermediate, err := x509util.CreateCertificate(intermediateTemplate, root, intermediateKey.Public(), rootKey)
			if err != nil {
				t.Fatal(err)
			}

			request, err := x509util.CreateCertificateRequest("leaf.example", []string{"leaf.example"}, leafKey)
			if err != nil {
				t.Fatal(err)
			}
			if err := request.CheckSignature(); err != nil {
				t.Fatalf("CSR proof of possession: %v", err)
			}
			leafTemplate, err := x509util.CreateCertificateTemplate(request)
			if err != nil {
				t.Fatal(err)
			}
			leafTemplate.SerialNumber = big.NewInt(3)
			leafTemplate.NotBefore = now.Add(-time.Hour)
			leafTemplate.NotAfter = now.Add(24 * time.Hour)
			leafTemplate.KeyUsage = x509.KeyUsageDigitalSignature
			leafTemplate.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			leaf, err := x509util.CreateCertificate(leafTemplate, intermediate, leafKey.Public(), intermediateKey)
			if err != nil {
				t.Fatal(err)
			}

			for _, cert := range []*x509.Certificate{root, intermediate, leaf} {
				if cert.SignatureAlgorithm != tc.signature || cert.PublicKeyAlgorithm != x509.MLDSA {
					t.Fatalf("wrong certificate algorithm: %v, %v", cert.SignatureAlgorithm, cert.PublicKeyAlgorithm)
				}
				if len(cert.Signature) != tc.signatureSize {
					t.Fatalf("signature size = %d, want %d", len(cert.Signature), tc.signatureSize)
				}
				publicKey, ok := cert.PublicKey.(*mldsa.PublicKey)
				if !ok || len(publicKey.Bytes()) != tc.publicKeySize {
					t.Fatalf("wrong ML-DSA public key size or type: %T", cert.PublicKey)
				}
				checkSignedObjectAlgorithm(t, cert.Raw, tc.oid)
				checkPublicKeyAlgorithm(t, cert.RawSubjectPublicKeyInfo, tc.oid)
			}
			checkSignedObjectAlgorithm(t, request.Raw, tc.oid)
			if err := root.CheckSignatureFrom(root); err != nil {
				t.Fatal(err)
			}
			if err := intermediate.CheckSignatureFrom(root); err != nil {
				t.Fatal(err)
			}
			if err := leaf.CheckSignatureFrom(intermediate); err != nil {
				t.Fatal(err)
			}
			roots := x509.NewCertPool()
			roots.AddCert(root)
			intermediates := x509.NewCertPool()
			intermediates.AddCert(intermediate)
			if _, err := leaf.Verify(x509.VerifyOptions{
				Roots:         roots,
				Intermediates: intermediates,
				CurrentTime:   now,
				DNSName:       "leaf.example",
			}); err != nil {
				t.Fatalf("ML-DSA chain verification: %v", err)
			}

			crlDER, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
				Number:     big.NewInt(1),
				ThisUpdate: now,
				NextUpdate: now.Add(24 * time.Hour),
				RevokedCertificateEntries: []x509.RevocationListEntry{{
					SerialNumber:   leaf.SerialNumber,
					RevocationTime: now,
				}},
			}, intermediate, intermediateKey)
			if err != nil {
				t.Fatal(err)
			}
			crl, err := x509util.ParseRevocationList(crlDER)
			if err != nil {
				t.Fatal(err)
			}
			if err := crl.CheckSignatureFrom(intermediate); err != nil {
				t.Fatalf("ML-DSA CRL verification: %v", err)
			}
			if len(crl.RevokedCertificateEntries) != 1 || crl.RevokedCertificateEntries[0].SerialNumber.Cmp(leaf.SerialNumber) != 0 {
				t.Fatal("CRL did not preserve the revoked serial")
			}
			checkSignedObjectAlgorithm(t, crlDER, tc.oid)

			if err := leaf.CheckSignatureFrom(root); err == nil {
				t.Fatal("certificate accepted an unrelated issuer")
			}
			corruptCertificateAlgorithm(t, leaf.Raw, intermediate)
			corruptCertificateSignature(t, leaf.Raw, intermediate)
			corruptCSRSignature(t, request.Raw)
			corruptCRLSignature(t, crlDER, intermediate)
			checkKeyFormatRefusals(t, rootKey, tc.oid)
			checkMLDSANegativeObjects(t, tc.name, rootKey, root, intermediate, leaf, request, crl, crlDER)
		})
	}
}

func generateMLDSAKey(t *testing.T, name string) *mldsa.PrivateKey {
	t.Helper()
	key, err := keyutil.GenerateKey("AKP", name, 0)
	if err != nil {
		t.Fatal(err)
	}
	signer, ok := key.(*mldsa.PrivateKey)
	if !ok {
		t.Fatalf("wrong key type: %T", key)
	}
	return signer
}

func checkSignedObjectAlgorithm(t *testing.T, der []byte, want asn1.ObjectIdentifier) {
	t.Helper()
	var signed struct {
		TBS       asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}
	rest, err := asn1.Unmarshal(der, &signed)
	if err != nil || len(rest) != 0 {
		t.Fatalf("parse signed object algorithm: %v", err)
	}
	if !signed.Algorithm.Algorithm.Equal(want) || len(signed.Algorithm.Parameters.FullBytes) != 0 {
		t.Fatal("unexpected signature OID or parameters")
	}
}

func checkPublicKeyAlgorithm(t *testing.T, der []byte, want asn1.ObjectIdentifier) {
	t.Helper()
	var info struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	rest, err := asn1.Unmarshal(der, &info)
	if err != nil || len(rest) != 0 {
		t.Fatalf("parse public key algorithm: %v", err)
	}
	if !info.Algorithm.Algorithm.Equal(want) || len(info.Algorithm.Parameters.FullBytes) != 0 {
		t.Fatal("unexpected public key OID or parameters")
	}
}

func corruptCertificateSignature(t *testing.T, der []byte, issuer *x509.Certificate) {
	t.Helper()
	corrupt := bytes.Clone(der)
	corrupt[len(corrupt)-1] ^= 1
	requireSignedObjectRejection(t, "certificate", corrupt, issuer)
}

func corruptCertificateAlgorithm(t *testing.T, der []byte, issuer *x509.Certificate) {
	t.Helper()
	corrupt := mutateSignedAlgorithm(t, der, func(algorithm *pkix.AlgorithmIdentifier) {
		algorithm.Algorithm = asn1.ObjectIdentifier{1, 2, 3, 4}
	})
	requireSignedObjectRejection(t, "certificate", corrupt, issuer)
}

func corruptCSRSignature(t *testing.T, der []byte) {
	t.Helper()
	corrupt := bytes.Clone(der)
	corrupt[len(corrupt)-1] ^= 1
	requireSignedObjectRejection(t, "csr", corrupt, nil)
}

func corruptCRLSignature(t *testing.T, der []byte, issuer *x509.Certificate) {
	t.Helper()
	corrupt := bytes.Clone(der)
	corrupt[len(corrupt)-1] ^= 1
	requireSignedObjectRejection(t, "crl", corrupt, issuer)
}

func checkKeyFormatRefusals(t *testing.T, signer crypto.Signer, want asn1.ObjectIdentifier) {
	t.Helper()
	spki, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil {
		t.Fatal(err)
	}
	var info struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(spki, &info); err != nil {
		t.Fatal(err)
	}
	if !info.Algorithm.Algorithm.Equal(want) || len(info.Algorithm.Parameters.FullBytes) != 0 {
		t.Fatal("unexpected SPKI algorithm")
	}
	info.Algorithm.Parameters = asn1.RawValue{Tag: asn1.TagNull}
	withParameters, err := asn1.Marshal(info)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x509.ParsePKIXPublicKey(withParameters); err == nil {
		t.Fatal("SPKI accepted forbidden parameters")
	}
	info.Algorithm.Parameters = asn1.RawValue{}
	info.Algorithm.Algorithm = asn1.ObjectIdentifier{1, 2, 3, 4}
	withWrongOID, err := asn1.Marshal(info)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x509.ParsePKIXPublicKey(withWrongOID); err == nil {
		t.Fatal("SPKI accepted an unrelated OID")
	}
	info.Algorithm.Algorithm = want
	info.PublicKey.Bytes = info.PublicKey.Bytes[:len(info.PublicKey.Bytes)-1]
	info.PublicKey.BitLength -= 8
	shortKey, err := asn1.Marshal(info)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x509.ParsePKIXPublicKey(shortKey); err == nil {
		t.Fatal("SPKI accepted a truncated public key")
	}

	pkcs8, err := x509.MarshalPKCS8PrivateKey(signer)
	if err != nil {
		t.Fatal(err)
	}
	var privateInfo struct {
		Version    int
		Algorithm  pkix.AlgorithmIdentifier
		PrivateKey []byte
	}
	if _, err := asn1.Unmarshal(pkcs8, &privateInfo); err != nil {
		t.Fatal(err)
	}
	if !privateInfo.Algorithm.Algorithm.Equal(want) || len(privateInfo.Algorithm.Parameters.FullBytes) != 0 {
		t.Fatal("unexpected PKCS#8 algorithm")
	}
	if len(privateInfo.PrivateKey) != 2+mldsa.PrivateKeySize || privateInfo.PrivateKey[0] != 0x80 || privateInfo.PrivateKey[1] != mldsa.PrivateKeySize {
		t.Fatal("PKCS#8 does not use the RFC 9881 seed representation")
	}
	if _, err := x509.ParsePKCS8PrivateKey(pkcs8); err != nil {
		t.Fatalf("PKCS#8 seed import: %v", err)
	}
	privateInfo.Algorithm.Parameters = asn1.RawValue{Tag: asn1.TagNull}
	withParameters, err = asn1.Marshal(privateInfo)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x509.ParsePKCS8PrivateKey(withParameters); err == nil {
		t.Fatal("PKCS#8 accepted forbidden parameters")
	}
	privateInfo.Algorithm.Parameters = asn1.RawValue{}
	privateInfo.Algorithm.Algorithm = asn1.ObjectIdentifier{1, 2, 3, 4}
	withWrongOID, err = asn1.Marshal(privateInfo)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x509.ParsePKCS8PrivateKey(withWrongOID); err == nil {
		t.Fatal("PKCS#8 accepted an unrelated OID")
	}
}
