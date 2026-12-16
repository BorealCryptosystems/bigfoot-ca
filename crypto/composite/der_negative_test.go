package composite

import (
	"bytes"
	"crypto/x509"
	"errors"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func alteredTBS(t *testing.T, object []byte, change func([]derElement) [][]byte) ([]byte, []byte) {
	t.Helper()
	outer, err := splitSequence(object)
	if err != nil || len(outer) != 3 {
		t.Fatal("unexpected signed object")
	}
	fields, err := splitSequence(outer[0].full)
	if err != nil {
		t.Fatal(err)
	}
	tbs, err := sequence(change(fields)...)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := sequence(tbs, outer[1].full, outer[2].full)
	if err != nil {
		t.Fatal(err)
	}
	return encoded, tbs
}

func unchangedFields(fields []derElement) [][]byte {
	out := make([][]byte, len(fields))
	for i := range fields {
		out[i] = fields[i].full
	}
	return out
}

func TestCertificateAndCRLRejectExtraFields(t *testing.T) {
	objects, key := testCompositeObjects(t, MLDSA44Ed25519)
	extra := []byte{0x05, 0x00}
	for _, item := range []struct {
		index int
		parse func([]byte, DERLimits) error
		sign  func([]byte, *PrivateKey, DERLimits) ([]byte, error)
	}{
		{3, func(b []byte, l DERLimits) error { _, e := ParseCertificate(b, l); return e }, MarshalCertificate},
		{4, func(b []byte, l DERLimits) error { _, e := ParseRevocationList(b, l); return e }, MarshalRevocationList},
	} {
		malformed, tbs := alteredTBS(t, objects[item.index], func(fields []derElement) [][]byte {
			return append(unchangedFields(fields), extra)
		})
		if item.parse(malformed, testDERLimits) == nil {
			t.Fatalf("object %d accepted extra TBS field", item.index)
		}
		if _, err := item.sign(tbs, key, testDERLimits); err == nil {
			t.Fatalf("object %d signed extra TBS field", item.index)
		}
	}
	duplicateExtension, _ := alteredTBS(t, objects[3], func(fields []derElement) [][]byte {
		fieldsDER := unchangedFields(fields)
		return append(fieldsDER, fieldsDER[len(fieldsDER)-1])
	})
	if _, err := ParseCertificate(duplicateExtension, testDERLimits); err == nil {
		t.Fatal("accepted duplicate certificate extension field")
	}
	versionless, _ := alteredTBS(t, objects[3], func(fields []derElement) [][]byte {
		return unchangedFields(fields[1:])
	})
	if _, err := ParseCertificate(versionless, testDERLimits); err == nil {
		t.Fatal("accepted versionless composite certificate")
	}
}

func TestSignedDERRejectsMissingAndAlteredComponents(t *testing.T) {
	for _, profile := range []Profile{MLDSA44Ed25519, MLDSA65P256, MLDSA87P384} {
		t.Run(profileName(profile), func(t *testing.T) {
			objects, key := testCompositeObjects(t, profile)
			spec, _ := profile.spec()
			public, err := key.PublicKey()
			if err != nil {
				t.Fatal(err)
			}
			for index := 2; index <= 4; index++ {
				outer, err := splitSequence(objects[index])
				if err != nil {
					t.Fatal(err)
				}
				signature, err := parseAlignedBits(outer[2])
				if err != nil {
					t.Fatal(err)
				}
				partial, err := sequence(outer[0].full, outer[1].full, bitString(signature[:spec.sigSize]))
				if err != nil {
					t.Fatal(err)
				}
				if parseSignedFamily(index, partial) == nil {
					t.Fatalf("object %d accepted missing traditional signature", index)
				}
				for _, position := range []int{0, len(signature) - 1} {
					corrupt := append([]byte(nil), signature...)
					corrupt[position] ^= 1
					encoded, err := sequence(outer[0].full, outer[1].full, bitString(corrupt))
					if err != nil {
						t.Fatal(err)
					}
					if parseSignedFamily(index, encoded) == nil {
						signed, err := parseSignedDER(encoded, testDERLimits)
						if err != nil || signed.VerifySignature(public) == nil {
							t.Fatalf("object %d accepted altered component at %d", index, position)
						}
					}
				}
			}
		})
	}
}

func parseSignedFamily(index int, der []byte) error {
	switch index {
	case 2:
		_, err := ParseCertificateRequest(der, testDERLimits)
		return err
	case 3:
		_, err := ParseCertificate(der, testDERLimits)
		return err
	case 4:
		_, err := ParseRevocationList(der, testDERLimits)
		return err
	default:
		return ErrDER
	}
}

func TestSignedDERRejectsAlgorithmConfusion(t *testing.T) {
	objects, _ := testCompositeObjects(t, MLDSA65P256)
	other, err := algorithmDER(MLDSA87P384)
	if err != nil {
		t.Fatal(err)
	}
	for _, index := range []int{3, 4} {
		malformed, _ := alteredTBS(t, objects[index], func(fields []derElement) [][]byte {
			out := unchangedFields(fields)
			if index == 3 {
				out[2] = other
			} else {
				out[1] = other
			}
			return out
		})
		if parseSignedFamily(index, malformed) == nil {
			t.Fatalf("object %d accepted inner/outer OID mismatch", index)
		}
	}
	for _, index := range []int{2, 3, 4} {
		outer, err := splitSequence(objects[index])
		if err != nil {
			t.Fatal(err)
		}
		algFields, err := splitSequence(outer[1].full)
		if err != nil {
			t.Fatal(err)
		}
		withNull, err := sequence(algFields[0].full, []byte{0x05, 0x00})
		if err != nil {
			t.Fatal(err)
		}
		malformed, err := sequence(outer[0].full, withNull, outer[2].full)
		if err != nil || parseSignedFamily(index, malformed) == nil {
			t.Fatalf("object %d accepted algorithm parameters: %v", index, err)
		}
	}
}

func TestPKCS8RejectsPrivateErrorDisclosureAndVariants(t *testing.T) {
	objects, _ := testCompositeObjects(t, MLDSA65P256)
	parts, err := splitSequence(objects[0])
	if err != nil {
		t.Fatal(err)
	}
	corruptPrivate := append([]byte(nil), parts[2].value...)
	corruptPrivate[mldsa.PrivateKeySize] = 0x11
	malformed, err := sequence(parts[0].full, parts[1].full, wrapDER(0x04, corruptPrivate))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParsePKCS8PrivateKey(malformed, testDERLimits); !errors.Is(err, ErrDER) || err.Error() != ErrDER.Error() {
		t.Fatal("private-key parse error was not sanitized")
	}
	withAttributes, err := sequence(parts[0].full, parts[1].full, parts[2].full, []byte{0xa0, 0x00})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParsePKCS8PrivateKey(withAttributes, testDERLimits); err == nil {
		t.Fatal("accepted unsupported attributes")
	}
	versionOneWithoutPublic, err := sequence([]byte{0x02, 0x01, 0x01}, parts[1].full, parts[2].full)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParsePKCS8PrivateKey(versionOneWithoutPublic, testDERLimits); err == nil {
		t.Fatal("accepted version one without public key")
	}
	algorithmFields, err := splitSequence(parts[1].full)
	if err != nil {
		t.Fatal(err)
	}
	withNull, err := sequence(algorithmFields[0].full, []byte{0x05, 0x00})
	if err != nil {
		t.Fatal(err)
	}
	wrongAlgorithm, err := sequence(parts[0].full, withNull, parts[2].full)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParsePKCS8PrivateKey(wrongAlgorithm, testDERLimits); err == nil {
		t.Fatal("accepted PKCS#8 parameters")
	}
	if _, err := x509.ParseECPrivateKey(parts[2].value[mldsa.PrivateKeySize:]); err != nil {
		t.Fatalf("independent Go RFC 5915 parser rejected component format: %v", err)
	}
}

func TestDERCanonicalityAndLimits(t *testing.T) {
	objects, key := testCompositeObjects(t, MLDSA44Ed25519)
	if objects[0][1] >= 0x80 {
		t.Fatal("PKCS#8 fixture unexpectedly uses a long length")
	}
	nonminimal := append([]byte{0x30, 0x81, objects[0][1]}, objects[0][2:]...)
	if _, err := ParsePKCS8PrivateKey(nonminimal, testDERLimits); err == nil {
		t.Fatal("accepted nonminimal short length")
	}
	for _, limits := range []DERLimits{
		{MaxBytes: 1 << 20, MaxDepth: 1, MaxElements: 10000},
		{MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 1},
	} {
		if _, err := ParsePKCS8PrivateKey(objects[0], limits); err == nil {
			t.Fatal("accepted restrictive parse limits")
		}
	}
	short := DERLimits{MaxBytes: 1, MaxDepth: 32, MaxElements: 10000}
	if _, err := MarshalPKCS8PrivateKey(key, short); err == nil {
		t.Fatal("PKCS#8 output exceeded limit")
	}
	public, err := key.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := MarshalSubjectPublicKeyInfo(public, short); err == nil {
		t.Fatal("SPKI output exceeded limit")
	}
	for index := 2; index <= 4; index++ {
		outer, err := splitSequence(objects[index])
		if err != nil {
			t.Fatal(err)
		}
		var sign func([]byte, *PrivateKey, DERLimits) ([]byte, error)
		switch index {
		case 2:
			sign = MarshalCertificateRequest
		case 3:
			sign = MarshalCertificate
		case 4:
			sign = MarshalRevocationList
		}
		if _, err := sign(outer[0].full, key, short); err == nil {
			t.Fatalf("object %d exceeded output limit", index)
		}
	}
	spki, err := splitSequence(objects[1])
	if err != nil {
		t.Fatal(err)
	}
	bits := append([]byte(nil), spki[1].full...)
	bits[len(bits)-len(spki[1].value)] = 1
	unaligned, err := sequence(spki[0].full, bits)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseSubjectPublicKeyInfo(unaligned, testDERLimits); err == nil {
		t.Fatal("accepted unused bits in SPKI")
	}
	set := []byte{0x31, 0x06, 0x02, 0x01, 0x02, 0x02, 0x01, 0x01}
	if validateDER(set, testDERLimits) == nil {
		t.Fatal("accepted unsorted DER SET")
	}
	if bytes.Equal(objects[0], nonminimal) {
		t.Fatal("nonminimal mutation did not change input")
	}
}

func TestDERTimeEnumAndExtensionDefaults(t *testing.T) {
	for _, input := range [][]byte{
		{0x0a, 0x02, 0x00, 0x01},
		wrapDER(0x17, []byte("261204120000+")),
		wrapDER(0x18, []byte("20261204120000+")),
		{0x06, 0x02, 0x80, 0x00},
	} {
		if validateDER(input, testDERLimits) == nil {
			t.Fatal("accepted noncanonical primitive")
		}
	}
	largeArc := []byte{0x06, 0x07, 0x69, 0x88, 0x80, 0x80, 0x80, 0x00, 0x01}
	if err := validateDER(largeArc, testDERLimits); err != nil {
		t.Fatalf("rejected canonical large OID arc: %v", err)
	}
	objects, _ := testCompositeObjects(t, MLDSA44Ed25519)
	certificate, _ := alteredTBS(t, objects[3], func(fields []derElement) [][]byte {
		out := unchangedFields(fields)
		extField := fields[len(fields)-1]
		inner, _, err := readElement(extField.value)
		if err != nil {
			t.Fatal(err)
		}
		extensions, err := splitSequence(inner.full)
		if err != nil || len(extensions) == 0 {
			t.Fatal("missing extensions")
		}
		first, err := splitSequence(extensions[0].full)
		if err != nil || len(first) < 2 || len(first) > 3 {
			t.Fatal("unexpected extension")
		}
		withDefault, err := sequence(first[0].full, []byte{0x01, 0x01, 0x00}, first[len(first)-1].full)
		if err != nil {
			t.Fatal(err)
		}
		parts := [][]byte{withDefault}
		for _, extension := range extensions[1:] {
			parts = append(parts, extension.full)
		}
		sequenceDER, err := sequence(parts...)
		if err != nil {
			t.Fatal(err)
		}
		out[len(out)-1] = wrapDER(0xa3, sequenceDER)
		return out
	})
	if _, err := ParseCertificate(certificate, testDERLimits); err == nil {
		t.Fatal("accepted explicit critical FALSE default")
	}
}
