package composite

import (
	"bytes"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"testing"
)

func TestExtendedCRLDistributionAndIssuingPoints(t *testing.T) {
	limits := DERLimits{MaxBytes: 4096, MaxDepth: 16, MaxElements: 100}
	issuer, err := asn1.Marshal(pkix.Name{CommonName: "CRL signer"}.ToRDNSequence())
	if err != nil {
		t.Fatal(err)
	}
	uri := wrapDER(0x86, []byte("https://ca.example.test/crl"))
	fullName := wrapDER(0xa0, uri)
	distribution := wrapDER(0xa0, fullName)
	reasons := wrapDER(0x81, []byte{6, 0x40})
	crlIssuer := wrapDER(0xa2, wrapDER(0xa4, issuer))
	point, err := sequence(distribution, reasons, crlIssuer)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := sequence(point)
	if err != nil {
		t.Fatal(err)
	}
	points, err := readExtendedCRLDistributionPoints(encoded, limits)
	if err != nil || len(points) != 1 || len(points[0].names) != 1 ||
		points[0].reasons != 1<<1 || !points[0].hasReasons ||
		!bytes.Equal(points[0].crlIssuer, issuer) {
		t.Fatalf("distribution point lost fields: %+v, %v", points, err)
	}
	idp, err := sequence(distribution, wrapDER(0x83, []byte{6, 0x40}), wrapDER(0x84, []byte{0xff}))
	if err != nil {
		t.Fatal(err)
	}
	issuing, err := readExtendedCRLIssuingPoint(idp, limits)
	if err != nil || !issuing.indirect || !issuing.hasReasons || issuing.reasons != 1<<1 ||
		len(issuing.names) != 1 {
		t.Fatalf("issuing point lost fields: %+v, %v", issuing, err)
	}
	if _, err := readPathCRLDistributionPoints(encoded, limits); !errors.Is(err, ErrChain) {
		t.Fatalf("legacy direct parser accepted indirect partial point: %v", err)
	}
	if err := readPathIssuingDistributionPoint(idp, pathCertificate{}, limits); !errors.Is(err, ErrChain) {
		t.Fatalf("legacy direct parser accepted indirect partial IDP: %v", err)
	}
}

func TestExtendedCRLRelativePointAndMalformedFields(t *testing.T) {
	limits := DERLimits{MaxBytes: 4096, MaxDepth: 16, MaxElements: 100}
	name, err := asn1.Marshal(pkix.Name{CommonName: "relative"}.ToRDNSequence())
	if err != nil {
		t.Fatal(err)
	}
	rdns, err := splitSequence(name)
	if err != nil || len(rdns) != 1 {
		t.Fatal(err)
	}
	relative := wrapDER(0xa0, wrapDER(0xa1, rdns[0].value))
	point, err := sequence(relative)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := sequence(point)
	if err != nil {
		t.Fatal(err)
	}
	points, err := readExtendedCRLDistributionPoints(encoded, limits)
	if err != nil || len(points) != 1 || !bytes.Equal(points[0].relativeRDN, rdns[0].full) {
		t.Fatalf("relative point refused: %+v, %v", points, err)
	}
	issuer, err := asn1.Marshal(pkix.Name{CommonName: "issuer"}.ToRDNSequence())
	if err != nil {
		t.Fatal(err)
	}
	budget := 1
	matched, err := pathCRLPointMatches(points[0], &pathCRLIssuingPoint{
		relativeRDN: rdns[0].full,
	}, issuer, issuer, limits, &budget)
	if err != nil || !matched || budget != 0 {
		t.Fatalf("relative name comparison failed: %v, %v, work=%d", matched, err, budget)
	}
	budget = 0
	if matched, err := pathCRLPointMatches(points[0], &pathCRLIssuingPoint{
		relativeRDN: rdns[0].full,
	}, issuer, issuer, limits, &budget); matched || !errors.Is(err, ErrChain) {
		t.Fatalf("exhausted relative name work accepted: %v, %v", matched, err)
	}
	small := limits
	small.MaxBytes = len(issuer) + len(rdns[0].full) - 1
	if _, err := pathCRLRelativeName(issuer, rdns[0].full, small); !errors.Is(err, ErrChain) {
		t.Fatalf("oversized relative DN accepted: %v", err)
	}
	if _, err := readPathCRLDistributionPoints(encoded, limits); !errors.Is(err, ErrChain) {
		t.Fatalf("legacy direct parser accepted relative point: %v", err)
	}
	for _, fields := range [][][]byte{
		{wrapDER(0x81, []byte{6, 0x40})},
		{relative, relative},
		{wrapDER(0xa0, wrapDER(0xa1, nil))},
		{relative, wrapDER(0x81, []byte{8, 0x40})},
		{wrapDER(0x81, []byte{6, 0x40}), relative},
	} {
		badPoint, err := sequence(fields...)
		if err != nil {
			t.Fatal(err)
		}
		bad, err := sequence(badPoint)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := readExtendedCRLDistributionPoints(bad, limits); !errors.Is(err, ErrChain) {
			t.Fatalf("accepted malformed DP %x: %v", bad, err)
		}
	}
	for _, fields := range [][][]byte{
		{wrapDER(0x84, []byte{0x00})},
		{wrapDER(0x83, []byte{8, 0x40})},
		{wrapDER(0x82, []byte{0xff}), wrapDER(0x81, []byte{0xff})},
		{wrapDER(0x85, []byte{0xff})},
	} {
		bad, err := sequence(fields...)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := readExtendedCRLIssuingPoint(bad, limits); !errors.Is(err, ErrChain) {
			t.Fatalf("accepted malformed IDP %x: %v", bad, err)
		}
	}
}
