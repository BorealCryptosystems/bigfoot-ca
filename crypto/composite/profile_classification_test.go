package composite

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"testing"
)

func TestRFC10073OIDClassification(t *testing.T) {
	for n := 36; n <= 55; n++ {
		oid := asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, n}
		want := n >= 37 && n <= 54
		if got := IsRFC10073OID(oid); got != want {
			t.Fatalf("OID %s classified %v, want %v", oid, got, want)
		}
	}
	if IsRFC10073OID(asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 39, 1}) {
		t.Fatal("child of an RFC 10073 OID accepted")
	}
	for _, n := range []int{39, 40, 54} {
		raw, err := asn1.Marshal(struct {
			TBS       asn1.RawValue
			Signature pkix.AlgorithmIdentifier
			Value     asn1.BitString
		}{
			TBS:       asn1.RawValue{FullBytes: []byte{0x30, 0x00}},
			Signature: pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, n}},
			Value:     asn1.BitString{Bytes: []byte{0}},
		})
		if err != nil || !HasRFC10073CertificateSignature(raw) {
			t.Fatalf("signature OID %d not classified: %v", n, err)
		}
	}
}
