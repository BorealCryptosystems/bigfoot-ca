package composite

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func TestCSRRejectsDifferentSubjectProfile(t *testing.T) {
	objects45, _ := testCompositeObjects(t, MLDSA65P256)
	objects49, _ := testCompositeObjects(t, MLDSA87P384)
	mutated, _ := alteredTBS(t, objects45[2], func(fields []derElement) [][]byte {
		out := unchangedFields(fields)
		out[2] = objects49[1]
		return out
	})
	if _, err := ParseCertificateRequest(mutated, testDERLimits); err == nil {
		t.Fatal("accepted CSR subject key with different composite profile")
	}
}

func TestInnerAlgorithmsRejectParameters(t *testing.T) {
	objects, _ := testCompositeObjects(t, MLDSA65P256)
	for _, index := range []int{3, 4} {
		mutated, _ := alteredTBS(t, objects[index], func(fields []derElement) [][]byte {
			out := unchangedFields(fields)
			algorithmIndex := 2
			if index == 4 {
				algorithmIndex = 1
			}
			algorithmFields, err := splitSequence(out[algorithmIndex])
			if err != nil {
				t.Fatal(err)
			}
			out[algorithmIndex], err = sequence(algorithmFields[0].full, []byte{0x05, 0x00})
			if err != nil {
				t.Fatal(err)
			}
			return out
		})
		if parseSignedFamily(index, mutated) == nil {
			t.Fatalf("object %d accepted inner algorithm parameters", index)
		}
	}
}

func TestPKCS8VersionOneRejectsAttributes(t *testing.T) {
	objects, key := testCompositeObjects(t, MLDSA65P256)
	parts, err := splitSequence(objects[0])
	if err != nil {
		t.Fatal(err)
	}
	public, err := key.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	withAttributes, err := sequence(
		[]byte{0x02, 0x01, 0x01}, parts[1].full, parts[2].full,
		[]byte{0xa0, 0x00}, wrapDER(0x81, append([]byte{0}, public.Bytes()...)),
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParsePKCS8PrivateKey(withAttributes, testDERLimits); err == nil {
		t.Fatal("accepted version one PKCS#8 attributes")
	}
}

func TestNestedPKIXFieldsRejectExtraData(t *testing.T) {
	objects, _ := testCompositeObjects(t, MLDSA44Ed25519)
	badValidity, _ := alteredTBS(t, objects[3], func(fields []derElement) [][]byte {
		out := unchangedFields(fields)
		validity, err := splitSequence(out[4])
		if err != nil {
			t.Fatal(err)
		}
		out[4], err = sequence(validity[0].full, validity[1].full, validity[1].full)
		if err != nil {
			t.Fatal(err)
		}
		return out
	})
	if _, err := ParseCertificate(badValidity, testDERLimits); err == nil {
		t.Fatal("accepted third certificate validity time")
	}
	emptyExtensions, _ := alteredTBS(t, objects[3], func(fields []derElement) [][]byte {
		out := unchangedFields(fields)
		out[len(out)-1] = []byte{0xa3, 0x02, 0x30, 0x00}
		return out
	})
	if _, err := ParseCertificate(emptyExtensions, testDERLimits); err == nil {
		t.Fatal("accepted empty certificate extensions")
	}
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
	rootDER, err := CreateCertificate(&x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "CRL fields CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}, nil, public, key, testDERLimits)
	if err != nil {
		t.Fatal(err)
	}
	root, err := ParseCertificate(rootDER, testDERLimits)
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := root.Metadata()
	if err != nil {
		t.Fatal(err)
	}
	crlDER, err := CreateRevocationList(&x509.RevocationList{
		Number: big.NewInt(1), ThisUpdate: now, NextUpdate: now.Add(time.Hour),
		RevokedCertificateEntries: []x509.RevocationListEntry{{
			SerialNumber: big.NewInt(2), RevocationTime: now, ReasonCode: 1,
		}},
	}, metadata, key, testDERLimits)
	if err != nil {
		t.Fatal(err)
	}
	badEntry, _ := alteredTBS(t, crlDER, func(fields []derElement) [][]byte {
		out := unchangedFields(fields)
		entries, err := splitSequence(out[5])
		if err != nil || len(entries) != 1 {
			t.Fatal("unexpected CRL entries")
		}
		entry, err := splitSequence(entries[0].full)
		if err != nil {
			t.Fatal(err)
		}
		entryFields := append(unchangedFields(entry), []byte{0x05, 0x00})
		bad, err := sequence(entryFields...)
		if err != nil {
			t.Fatal(err)
		}
		out[5], err = sequence(bad)
		if err != nil {
			t.Fatal(err)
		}
		return out
	})
	if _, err := ParseRevocationList(badEntry, testDERLimits); err == nil {
		t.Fatal("accepted extra CRL entry field")
	}
	badEntryExtension, _ := alteredTBS(t, crlDER, func(fields []derElement) [][]byte {
		out := unchangedFields(fields)
		entries, err := splitSequence(out[5])
		if err != nil || len(entries) != 1 {
			t.Fatal("unexpected CRL entries")
		}
		entry, err := splitSequence(entries[0].full)
		if err != nil || len(entry) != 3 {
			t.Fatal("missing CRL entry extension")
		}
		extensions, err := splitSequence(entry[2].full)
		if err != nil || len(extensions) != 1 {
			t.Fatal("unexpected CRL entry extensions")
		}
		extensionFields, err := splitSequence(extensions[0].full)
		if err != nil || len(extensionFields) != 2 {
			t.Fatal("unexpected CRL entry extension")
		}
		withDefault, err := sequence(extensionFields[0].full, []byte{0x01, 0x01, 0x00}, extensionFields[1].full)
		if err != nil {
			t.Fatal(err)
		}
		extensionList, err := sequence(withDefault)
		if err != nil {
			t.Fatal(err)
		}
		bad, err := sequence(entry[0].full, entry[1].full, extensionList)
		if err != nil {
			t.Fatal(err)
		}
		out[5], err = sequence(bad)
		if err != nil {
			t.Fatal(err)
		}
		return out
	})
	if _, err := ParseRevocationList(badEntryExtension, testDERLimits); err == nil {
		t.Fatal("accepted explicit critical FALSE in CRL entry extension")
	}
}
