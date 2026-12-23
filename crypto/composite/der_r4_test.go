package composite

import (
	"bytes"
	"encoding/asn1"
	"errors"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func TestCSRAttributeStructure(t *testing.T) {
	objects, key := testCompositeObjects(t, MLDSA44Ed25519)
	cases := []struct {
		name  string
		value []byte
	}{
		{"bare integer", []byte{0x02, 0x01, 0x01}},
		{"empty values", []byte{0x30, 0x06, 0x06, 0x02, 0x2a, 0x03, 0x31, 0x00}},
		{"extra attribute field", []byte{0x30, 0x0b, 0x06, 0x02, 0x2a, 0x03,
			0x31, 0x03, 0x0c, 0x01, 'x', 0x05, 0x00}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			malformed, info := alteredTBS(t, objects[2], func(fields []derElement) [][]byte {
				out := unchangedFields(fields)
				out[3] = wrapDER(0xa0, tc.value)
				return out
			})
			if _, err := ParseCertificateRequest(malformed, testDERLimits); !errors.Is(err, ErrDER) {
				t.Fatalf("parse error = %v, want ErrDER", err)
			}
			if _, err := MarshalCertificateRequest(info, key, testDERLimits); !errors.Is(err, ErrDER) {
				t.Fatalf("marshal error = %v, want ErrDER", err)
			}
		})
	}
	valid := []byte{0x30, 0x09, 0x06, 0x02, 0x2a, 0x03, 0x31, 0x03, 0x0c, 0x01, 'x'}
	if err := validateCSRAttributes(valid); err != nil {
		t.Fatalf("valid Attribute rejected: %v", err)
	}
	_, info := alteredTBS(t, objects[2], func(fields []derElement) [][]byte {
		out := unchangedFields(fields)
		out[3] = wrapDER(0xa0, valid)
		return out
	})
	encoded, err := MarshalCertificateRequest(info, key, testDERLimits)
	if err != nil {
		t.Fatalf("valid opaque Attribute refused: %v", err)
	}
	request, err := ParseCertificateRequest(encoded, testDERLimits)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := request.Metadata(); !errors.Is(err, ErrDER) {
		t.Fatalf("partial Go metadata was returned: %v", err)
	}
	attributes := request.Attributes()
	if len(attributes) != 1 || !bytes.Equal(attributes[0].OID, []byte{0x06, 0x02, 0x2a, 0x03}) ||
		len(attributes[0].Values) != 1 || !bytes.Equal(attributes[0].Values[0], []byte{0x0c, 0x01, 'x'}) {
		t.Fatal("signed attribute was lost")
	}
	// The last arc exceeds Go encoding/asn1's int32 range but is valid DER.
	largeOID := []byte{0x06, 0x06, 0x69, 0x90, 0x80, 0x80, 0x80, 0x00}
	largeAttribute, err := sequence(largeOID, []byte{0x31, 0x03, 0x0c, 0x01, 'x'})
	if err != nil {
		t.Fatal(err)
	}
	_, largeInfo := alteredTBS(t, objects[2], func(fields []derElement) [][]byte {
		out := unchangedFields(fields)
		out[3] = wrapDER(0xa0, largeAttribute)
		return out
	})
	largeCSR, err := MarshalCertificateRequest(largeInfo, key, testDERLimits)
	if err != nil {
		t.Fatalf("valid large-arc attribute refused: %v", err)
	}
	largeRequest, err := ParseCertificateRequest(largeCSR, testDERLimits)
	if err != nil {
		t.Fatalf("valid large-arc CSR refused: %v", err)
	}
	largeAttributes := largeRequest.Attributes()
	if len(largeAttributes) != 1 || !bytes.Equal(largeAttributes[0].OID, largeOID) {
		t.Fatal("large-arc attribute identifier was lost")
	}
}

func TestCSRExtensionRequestHasOneCompleteValue(t *testing.T) {
	objects, key := testCompositeObjects(t, MLDSA44Ed25519)
	requestOID, err := asn1.Marshal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 14})
	if err != nil {
		t.Fatal(err)
	}
	extensionOID, err := asn1.Marshal(asn1.ObjectIdentifier{1, 2, 3})
	if err != nil {
		t.Fatal(err)
	}
	extension, err := sequence(extensionOID, []byte{0x04, 0x00})
	if err != nil {
		t.Fatal(err)
	}
	extensions, err := sequence(extension)
	if err != nil {
		t.Fatal(err)
	}
	attribute := func(values ...[]byte) []byte {
		attr, err := sequence(requestOID, wrapDER(0x31, bytes.Join(values, nil)))
		if err != nil {
			t.Fatal(err)
		}
		return attr
	}
	valid := attribute(extensions)
	build := func(attributes []byte) ([]byte, []byte) {
		return alteredTBS(t, objects[2], func(fields []derElement) [][]byte {
			out := unchangedFields(fields)
			out[3] = wrapDER(0xa0, attributes)
			return out
		})
	}
	_, validInfo := build(valid)
	validCSR, err := MarshalCertificateRequest(validInfo, key, testDERLimits)
	if err != nil {
		t.Fatalf("valid extension request refused: %v", err)
	}
	parsed, err := ParseCertificateRequest(validCSR, testDERLimits)
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := parsed.Metadata()
	if err != nil || len(metadata.Extensions) != 1 {
		t.Fatalf("valid extension request missing from metadata: %v", err)
	}
	badCritical, err := sequence(extensionOID, []byte{0x01, 0x01, 0x00}, []byte{0x04, 0x00})
	if err != nil {
		t.Fatal(err)
	}
	badCriticalList, err := sequence(badCritical)
	if err != nil {
		t.Fatal(err)
	}
	duplicateExtensions, err := sequence(extension, extension)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name       string
		attributes []byte
	}{
		{"two values", attribute(extensions, extensions)},
		{"duplicate attributes", append(append([]byte(nil), valid...), valid...)},
		{"empty extensions", attribute([]byte{0x30, 0x00})},
		{"critical false", attribute(badCriticalList)},
		{"duplicate extension OID", attribute(duplicateExtensions)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			malformed, info := build(tc.attributes)
			if _, err := ParseCertificateRequest(malformed, testDERLimits); !errors.Is(err, ErrDER) {
				t.Fatalf("parse error = %v, want ErrDER", err)
			}
			if _, err := MarshalCertificateRequest(info, key, testDERLimits); !errors.Is(err, ErrDER) {
				t.Fatalf("marshal error = %v, want ErrDER", err)
			}
		})
	}
}

func TestCRLRejectsPresentEmptyRevokedList(t *testing.T) {
	objects, key := testCompositeObjects(t, MLDSA44Ed25519)
	malformed, tbs := alteredTBS(t, objects[4], func(fields []derElement) [][]byte {
		out := unchangedFields(fields)
		index := 4
		if timeTag(fields[index].tag) {
			index++
		}
		return append(append(out[:index:index], []byte{0x30, 0x00}), out[index:]...)
	})
	if _, err := ParseRevocationList(malformed, testDERLimits); !errors.Is(err, ErrDER) {
		t.Fatalf("parse error = %v, want ErrDER", err)
	}
	if _, err := MarshalRevocationList(tbs, key, testDERLimits); !errors.Is(err, ErrDER) {
		t.Fatalf("marshal error = %v, want ErrDER", err)
	}
	if _, err := ParseRevocationList(objects[4], testDERLimits); err != nil {
		t.Fatalf("valid empty CRL rejected: %v", err)
	}
}

func TestIssuerProfileAndOutputLimit(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	objects44, key44 := testCompositeObjects(t, MLDSA44Ed25519)
	objects45, key45 := testCompositeObjects(t, MLDSA65P256)
	parent44, err := ParseCertificate(objects44[3], testDERLimits)
	if err != nil {
		t.Fatal(err)
	}
	parentMetadata, err := parent44.Metadata()
	if err != nil {
		t.Fatal(err)
	}
	request45, err := ParseCertificateRequest(objects45[2], testDERLimits)
	if err != nil {
		t.Fatal(err)
	}
	if err := requireIssuerKey(parentMetadata, key45, testDERLimits); !errors.Is(err, ErrKey) {
		t.Fatalf("different issuer profile error = %v", err)
	}
	public45, err := key45.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CreateCertificate(parentMetadata, parentMetadata, public45, key45, testDERLimits); !errors.Is(err, ErrKey) {
		t.Fatalf("public certificate constructor profile error = %v", err)
	}
	mixedDER, err := CreateCertificate(parentMetadata, parentMetadata, public45, key44, testDERLimits)
	if err != nil {
		t.Fatalf("mixed subject/issuer profiles: %v", err)
	}
	mixed, err := ParseCertificate(mixedDER, testDERLimits)
	if err != nil || mixed.Profile() != MLDSA44Ed25519 || mixed.SubjectPublicKey().Profile() != MLDSA65P256 ||
		!bytes.Equal(mixed.SubjectPublicKey().Bytes(), public45.Bytes()) ||
		mixed.VerifySignature(parent44.SubjectPublicKey()) != nil || mixed.VerifySignature(public45) == nil {
		t.Fatalf("subject key was substituted for the issuer: %v", err)
	}
	wrongSigner, err := Generate(MLDSA44Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CreateCertificate(parentMetadata, parentMetadata, public45, wrongSigner, testDERLimits); !errors.Is(err, ErrKey) {
		t.Fatalf("same-profile wrong issuer error = %v", err)
	}
	if _, err := CreateCertificate(parentMetadata, nil, public45, key44, testDERLimits); !errors.Is(err, ErrKey) {
		t.Fatalf("self-signed certificate with unrelated keys error = %v", err)
	}
	if err := requireIssuerKey(parentMetadata, key44, testDERLimits); err != nil {
		t.Fatalf("matching issuer refused: %v", err)
	}
	limit := testDERLimits
	limit.MaxBytes = len(request45.TBS()) + 1
	if limit.MaxBytes <= len(parentMetadata.RawSubjectPublicKeyInfo) ||
		limit.MaxBytes >= len(objects45[2]) {
		t.Fatal("test limit does not separate input TBS and signed output")
	}
	if _, err := MarshalCertificateRequest(request45.TBS(), key45, limit); !errors.Is(err, ErrDER) {
		t.Fatalf("CSR output limit error = %v", err)
	}
	if bytes.Equal(parentMetadata.SubjectKeyId, nil) {
		t.Fatal("parent SKI unexpectedly empty")
	}
}
