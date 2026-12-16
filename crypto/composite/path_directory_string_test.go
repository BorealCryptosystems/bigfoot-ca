package composite

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"testing"
)

func TestDirectoryNameSubtreeComparison(t *testing.T) {
	name := func(rdns ...pkix.RelativeDistinguishedNameSET) []byte {
		t.Helper()
		encoded, err := asn1.Marshal(pkix.RDNSequence(rdns))
		if err != nil {
			t.Fatal(err)
		}
		return encoded
	}
	organization := asn1.ObjectIdentifier{2, 5, 4, 10}
	commonName := asn1.ObjectIdentifier{2, 5, 4, 3}
	base := name(pkix.RelativeDistinguishedNameSET{{Type: organization, Value: " Example  Corp "}})
	inside := name(
		pkix.RelativeDistinguishedNameSET{{Type: organization, Value: "example corp"}},
		pkix.RelativeDistinguishedNameSET{{Type: commonName, Value: "service"}},
	)
	if !directoryWithin(inside, base) {
		t.Fatal("equivalent UTF-8 distinguished names were not matched")
	}
	outside := name(
		pkix.RelativeDistinguishedNameSET{{Type: organization, Value: "unrelated"}},
		pkix.RelativeDistinguishedNameSET{{Type: commonName, Value: "service"}},
	)
	if directoryWithin(outside, base) {
		t.Fatal("unrelated distinguished name was accepted")
	}
	if directoryWithin(base, inside) {
		t.Fatal("shorter distinguished name was accepted within a longer base")
	}
	if !pathDNEqual(base, name(pkix.RelativeDistinguishedNameSET{{Type: organization, Value: "example corp"}})) {
		t.Fatal("equivalent distinguished names were not equal")
	}
	if pathDNEqual(base, inside) || pathDNEqual(base, outside) {
		t.Fatal("unequal distinguished names were treated as equal")
	}
}

func TestDirectoryStringComparison(t *testing.T) {
	if !pathDirectoryStringMatches([]byte("  Cafe\u0301  Services "), []byte("CAFÉ SERVICES")) {
		t.Fatal("normalization, folding, or space preparation failed")
	}
	if pathDirectoryStringMatches([]byte{0xff}, []byte("name")) {
		t.Fatal("malformed UTF-8 was accepted")
	}
	if !pathDirectoryStringMatches([]byte("\u2102"), []byte("c")) {
		t.Fatal("Unicode 3.2 compatibility folding failed")
	}
	if !pathDirectoryStringMatches([]byte("\u0340"), []byte("\u0300")) {
		t.Fatal("Unicode 3.2 normalization correction failed")
	}
	if pathDirectoryStringMatches([]byte("a \u0301"), []byte("a\u0301")) {
		t.Fatal("significant space before combining mark was removed")
	}
	for _, invalid := range []string{
		"\U0001f600", // Unassigned in Unicode 3.2.
		"\ue000",     // Private use.
		"\ufdd0",     // Non-character.
		"\ufffd",     // Replacement character.
	} {
		if pathDirectoryStringMatches([]byte(invalid), []byte(invalid)) {
			t.Errorf("prohibited value %U was accepted", []rune(invalid)[0])
		}
	}
}
