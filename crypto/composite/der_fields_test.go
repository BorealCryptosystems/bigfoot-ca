package composite

import (
	"bytes"
	"testing"
)

func TestLargeArcExtensionsRemainAvailable(t *testing.T) {
	objects, key := testCompositeObjects(t, MLDSA44Ed25519)
	oid := []byte{0x06, 0x06, 0x69, 0x90, 0x80, 0x80, 0x80, 0x00}
	extension, err := sequence(oid, []byte{0x01, 0x01, 0xff}, []byte{0x04, 0x03, 1, 2, 3})
	if err != nil {
		t.Fatal(err)
	}
	extensions, err := sequence(extension)
	if err != nil {
		t.Fatal(err)
	}
	check := func(label string, got []DERExtension) {
		t.Helper()
		if len(got) != 1 || !bytes.Equal(got[0].OID, oid) || !got[0].Critical ||
			!bytes.Equal(got[0].Value, []byte{1, 2, 3}) {
			t.Fatalf("%s extension changed: %+v", label, got)
		}
		got[0].OID[0] = 0
		got[0].Value[0] = 0
	}
	_, certTBS := alteredTBS(t, objects[3], func(fields []derElement) [][]byte {
		parts := unchangedFields(fields)
		for i, field := range fields {
			if field.tag == 0xa3 {
				parts[i] = wrapDER(0xa3, extensions)
				return parts
			}
		}
		return append(parts, wrapDER(0xa3, extensions))
	})
	certDER, err := MarshalCertificate(certTBS, key, testDERLimits)
	if err != nil {
		t.Fatalf("marshal certificate: %v", err)
	}
	cert, err := ParseCertificate(certDER, testDERLimits)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	check("certificate", cert.Extensions())
	check("certificate independent copy", cert.Extensions())
	if _, err := cert.Metadata(); err == nil {
		t.Fatal("Go metadata accepted an OID it cannot represent")
	}

	_, crlTBS := alteredTBS(t, objects[4], func(fields []derElement) [][]byte {
		parts := unchangedFields(fields)
		for i, field := range fields {
			if field.tag == 0xa0 {
				parts[i] = wrapDER(0xa0, extensions)
				return parts
			}
		}
		return append(parts, wrapDER(0xa0, extensions))
	})
	crlDER, err := MarshalRevocationList(crlTBS, key, testDERLimits)
	if err != nil {
		t.Fatalf("marshal CRL: %v", err)
	}
	crl, err := ParseRevocationList(crlDER, testDERLimits)
	if err != nil {
		t.Fatalf("parse CRL: %v", err)
	}
	check("CRL", crl.Extensions())
	check("CRL independent copy", crl.Extensions())
	if _, err := crl.Metadata(); err == nil {
		t.Fatal("Go metadata accepted an OID it cannot represent")
	}
	attribute, err := boundedSequence(testDERLimits, extensionRequestOID, wrapDER(0x31, extensions))
	if err != nil {
		t.Fatal(err)
	}
	_, csrInfo := alteredTBS(t, objects[2], func(fields []derElement) [][]byte {
		parts := unchangedFields(fields)
		parts[3] = wrapDER(0xa0, attribute)
		return parts
	})
	csrDER, err := MarshalCertificateRequest(csrInfo, key, testDERLimits)
	if err != nil {
		t.Fatalf("marshal CSR: %v", err)
	}
	csr, err := ParseCertificateRequest(csrDER, testDERLimits)
	if err != nil {
		t.Fatalf("parse CSR: %v", err)
	}
	check("CSR", csr.Extensions())
	if len(csr.Attributes()) != 1 || !bytes.Equal(csr.Attributes()[0].OID, extensionRequestOID) {
		t.Fatal("signed extension request lost")
	}
	if _, err := csr.Metadata(); err == nil {
		t.Fatal("Go metadata accepted an OID it cannot represent")
	}
}
