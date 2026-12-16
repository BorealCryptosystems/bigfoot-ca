package composite

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func TestForkIssuerWithLargeArcExtension(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	rootKey, err := Generate(MLDSA44Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	rootPublic, err := rootKey.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	rootDER, err := CreateCertificate(&x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "root"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}, nil, rootPublic, rootKey, testDERLimits)
	if err != nil {
		t.Fatal(err)
	}
	largeOID := []byte{0x06, 0x06, 0x69, 0x90, 0x80, 0x80, 0x80, 0x00}
	unknown, err := sequence(largeOID, []byte{0x04, 0x02, 0x05, 0x00})
	if err != nil {
		t.Fatal(err)
	}
	_, altered := alteredTBS(t, rootDER, func(fields []derElement) [][]byte {
		parts := unchangedFields(fields)
		for i, field := range fields {
			if field.tag != 0xa3 {
				continue
			}
			list, rest, err := readElement(field.value)
			if err != nil || len(rest) != 0 {
				t.Fatal("invalid fixture")
			}
			items, err := splitSequence(list.full)
			if err != nil {
				t.Fatal(err)
			}
			var encoded [][]byte
			for _, item := range items {
				encoded = append(encoded, item.full)
			}
			encoded = append(encoded, unknown)
			extensions, err := sequence(encoded...)
			if err != nil {
				t.Fatal(err)
			}
			parts[i] = wrapDER(0xa3, extensions)
			return parts
		}
		t.Fatal("missing root extensions")
		return nil
	})
	rootDER, err = MarshalCertificate(altered, rootKey, testDERLimits)
	if err != nil {
		t.Fatal(err)
	}
	root, err := ParseCertificate(rootDER, testDERLimits)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := root.Metadata(); err == nil {
		t.Fatal("Go metadata unexpectedly accepted large OID")
	}
	leafKey, err := Generate(MLDSA44Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	leafPublic, err := leafKey.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	leafDER, err := CreateCertificateFromIssuer(&x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "leaf"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature,
	}, root, leafPublic, rootKey, testDERLimits)
	if err != nil {
		t.Fatalf("issue from fork certificate: %v", err)
	}
	leaf, err := ParseCertificate(leafDER, testDERLimits)
	if err != nil || leaf.VerifySignature(rootPublic) != nil ||
		!bytes.Equal(leaf.IssuerDER(), root.SubjectDER()) {
		t.Fatalf("issued certificate invalid: %v", err)
	}
	crlDER, err := CreateRevocationListFromIssuer(&x509.RevocationList{
		Number: big.NewInt(1), ThisUpdate: now, NextUpdate: now.Add(time.Hour),
	}, root, rootKey, testDERLimits)
	if err != nil {
		t.Fatalf("create CRL from fork certificate: %v", err)
	}
	crl, err := ParseRevocationList(crlDER, testDERLimits)
	if err != nil || crl.VerifySignature(rootPublic) != nil ||
		!bytes.Equal(crl.IssuerDER(), root.SubjectDER()) {
		t.Fatalf("issued CRL invalid: %v", err)
	}
}

func TestForkIssuerAllProfiles(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	for _, profile := range []Profile{MLDSA44Ed25519, MLDSA65P256, MLDSA87P384} {
		t.Run(profileName(profile), func(t *testing.T) {
			objects, issuer := testCompositeObjects(t, profile)
			root, err := ParseCertificate(objects[3], testDERLimits)
			if err != nil {
				t.Fatal(err)
			}
			public, err := issuer.PublicKey()
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC().Truncate(time.Second)
			child, err := CreateCertificateFromIssuer(&x509.Certificate{
				SerialNumber: big.NewInt(88), Subject: pkix.Name{CommonName: "child"},
				NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
				KeyUsage: x509.KeyUsageDigitalSignature,
			}, root, public, issuer, testDERLimits)
			if err != nil {
				t.Fatal(err)
			}
			parsedChild, err := ParseCertificate(child, testDERLimits)
			if err != nil || parsedChild.VerifySignature(public) != nil {
				t.Fatalf("child verification: %v", err)
			}
			crl, err := CreateRevocationListFromIssuer(&x509.RevocationList{
				Number: big.NewInt(3), ThisUpdate: now, NextUpdate: now.Add(time.Hour),
			}, root, issuer, testDERLimits)
			if err != nil {
				t.Fatal(err)
			}
			parsedCRL, err := ParseRevocationList(crl, testDERLimits)
			if err != nil || parsedCRL.VerifySignature(public) != nil {
				t.Fatalf("CRL verification: %v", err)
			}
		})
	}
}
