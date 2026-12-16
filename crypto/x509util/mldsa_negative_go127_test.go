//go:build go1.27

package x509util_test

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"
)

func checkMLDSANegativeObjects(t *testing.T, name string, rootKey *mldsa.PrivateKey,
	root, intermediate, leaf *x509.Certificate, request *x509.CertificateRequest,
	crl *x509.RevocationList, crlDER []byte) {
	t.Helper()
	otherName, otherOID := nextMLDSAParameterSet(t, name)
	other := generateMLDSAKey(t, otherName)
	if err := mldsa.Verify(other.PublicKey(), leaf.RawTBSCertificate, leaf.Signature, nil); err == nil {
		t.Fatal("a signature verified with another ML-DSA parameter set")
	}
	if err := crl.CheckSignatureFrom(root); err == nil {
		t.Fatal("a CRL verified under an unrelated issuer")
	}

	for _, object := range []struct {
		name   string
		der    []byte
		issuer *x509.Certificate
	}{
		{"certificate", leaf.Raw, intermediate},
		{"csr", request.Raw, nil},
		{"crl", crlDER, intermediate},
	} {
		t.Run(object.name+"-null-parameters", func(t *testing.T) {
			mutated := mutateSignedAlgorithm(t, object.der, func(algorithm *pkix.AlgorithmIdentifier) {
				algorithm.Parameters = asn1.RawValue{Tag: asn1.TagNull}
			})
			requireSignedObjectRejection(t, object.name, mutated, object.issuer)
		})
		t.Run(object.name+"-other-ml-dsa-oid", func(t *testing.T) {
			mutated := mutateSignedAlgorithm(t, object.der, func(algorithm *pkix.AlgorithmIdentifier) {
				algorithm.Algorithm = otherOID
			})
			requireSignedObjectRejection(t, object.name, mutated, object.issuer)
		})
		t.Run(object.name+"-truncated", func(t *testing.T) {
			requireDERParsingFailure(t, object.name, object.der[:len(object.der)-1])
		})
		t.Run(object.name+"-suffix", func(t *testing.T) {
			requireDERParsingFailure(t, object.name, append(bytes.Clone(object.der), 0))
		})
	}

	t.Run("certificate-public-key-changed", func(t *testing.T) {
		mutated := mutateEmbeddedPublicKey(t, leaf.Raw, leaf.RawSubjectPublicKeyInfo)
		requireSignedObjectRejection(t, "certificate", mutated, intermediate)
	})
	t.Run("csr-public-key-changed", func(t *testing.T) {
		mutated := mutateEmbeddedPublicKey(t, request.Raw, request.RawSubjectPublicKeyInfo)
		requireSignedObjectRejection(t, "csr", mutated, nil)
	})
	t.Run("cross-set-spki", func(t *testing.T) {
		var spki struct {
			Algorithm pkix.AlgorithmIdentifier
			PublicKey asn1.BitString
		}
		if _, err := asn1.Unmarshal(root.RawSubjectPublicKeyInfo, &spki); err != nil {
			t.Fatal(err)
		}
		spki.Algorithm.Algorithm = otherOID
		mutated, err := asn1.Marshal(spki)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := x509.ParsePKIXPublicKey(mutated); err == nil {
			t.Fatal("SPKI accepted another parameter set with the original key bytes")
		}
	})
	t.Run("cross-set-pkcs8-key-binding", func(t *testing.T) {
		pkcs8, err := x509.MarshalPKCS8PrivateKey(rootKey)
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
		privateInfo.Algorithm.Algorithm = otherOID
		mutated, err := asn1.Marshal(privateInfo)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := x509.ParsePKCS8PrivateKey(mutated)
		if err != nil {
			t.Fatalf("the OID selects a valid different seed-based key: %v", err)
		}
		newKey, ok := parsed.(*mldsa.PrivateKey)
		if !ok {
			t.Fatalf("wrong imported key type: %T", parsed)
		}
		newSPKI, err := x509.MarshalPKIXPublicKey(newKey.Public())
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(newSPKI, root.RawSubjectPublicKeyInfo) {
			t.Fatal("a cross-set key matched the original certificate")
		}
		if err := mldsa.Verify(newKey.PublicKey(), root.RawTBSCertificate, root.Signature, nil); err == nil {
			t.Fatal("a cross-set key verified the original certificate signature")
		}
	})
	t.Run("malformed-pem", func(t *testing.T) {
		if _, err := pemutil.ParseCertificate([]byte("-----BEGIN CERTIFICATE-----\n!\n-----END CERTIFICATE-----\n")); err == nil {
			t.Fatal("malformed certificate PEM accepted")
		}
		if _, err := pemutil.ParseCertificateRequest([]byte("-----BEGIN CERTIFICATE REQUEST-----\n!\n-----END CERTIFICATE REQUEST-----\n")); err == nil {
			t.Fatal("malformed CSR PEM accepted")
		}
	})
}

func nextMLDSAParameterSet(t *testing.T, name string) (string, asn1.ObjectIdentifier) {
	t.Helper()
	switch name {
	case "ML-DSA-44":
		return "ML-DSA-65", asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}
	case "ML-DSA-65":
		return "ML-DSA-87", asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}
	case "ML-DSA-87":
		return "ML-DSA-44", asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}
	default:
		t.Fatalf("unknown ML-DSA parameter set: %s", name)
		return "", nil
	}
}

func mutateSignedAlgorithm(t *testing.T, der []byte, mutate func(*pkix.AlgorithmIdentifier)) []byte {
	t.Helper()
	var signed struct {
		TBS       asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}
	rest, err := asn1.Unmarshal(der, &signed)
	if err != nil || len(rest) != 0 {
		t.Fatalf("signed object DER: %v", err)
	}
	mutate(&signed.Algorithm)
	result, err := asn1.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func mutateEmbeddedPublicKey(t *testing.T, der, spki []byte) []byte {
	t.Helper()
	start := bytes.Index(der, spki)
	if start < 0 || len(spki) < 2 {
		t.Fatal("subject public key not found in signed object")
	}
	mutated := bytes.Clone(der)
	mutated[start+len(spki)-1] ^= 1
	return mutated
}

func requireSignedObjectRejection(t *testing.T, kind string, der []byte, issuer *x509.Certificate) {
	t.Helper()
	switch kind {
	case "certificate":
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Logf("rejected during certificate parsing: %v", err)
			return
		}
		if err := cert.CheckSignatureFrom(issuer); err == nil {
			t.Fatal("mutated certificate signature accepted")
		} else {
			t.Logf("rejected during certificate verification: %v", err)
		}
	case "csr":
		request, err := x509.ParseCertificateRequest(der)
		if err != nil {
			t.Logf("rejected during CSR parsing: %v", err)
			return
		}
		if err := request.CheckSignature(); err == nil {
			t.Fatal("mutated CSR proof of possession accepted")
		} else {
			t.Logf("rejected during CSR verification: %v", err)
		}
	case "crl":
		crl, err := x509util.ParseRevocationList(der)
		if err != nil {
			t.Logf("rejected during CRL parsing: %v", err)
			return
		}
		if err := crl.CheckSignatureFrom(issuer); err == nil {
			t.Fatal("mutated CRL signature accepted")
		} else {
			t.Logf("rejected during CRL verification: %v", err)
		}
	default:
		t.Fatalf("unknown signed object kind: %s", kind)
	}
}

func requireDERParsingFailure(t *testing.T, kind string, der []byte) {
	t.Helper()
	var err error
	switch kind {
	case "certificate":
		_, err = x509.ParseCertificate(der)
	case "csr":
		_, err = x509.ParseCertificateRequest(der)
	case "crl":
		_, err = x509util.ParseRevocationList(der)
	default:
		t.Fatalf("unknown DER kind: %s", kind)
	}
	if err == nil {
		t.Fatalf("%s accepted truncated or suffixed DER", kind)
	}
}
