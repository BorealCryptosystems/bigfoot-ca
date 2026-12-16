package composite

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func TestVerifyChainCriticalUserNoticePolicy(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	policy := mustParseOID(t, "1.2.3.4")
	policyDER, err := asn1.Marshal(asn1.ObjectIdentifier{1, 2, 3, 4})
	if err != nil {
		t.Fatal(err)
	}
	base := newTestPath(t, MLDSA44Ed25519)
	issue := func(qualifierOID, value []byte, critical bool) testPath {
		t.Helper()
		qualifier := wrapDER(0x30, append(bytes.Clone(qualifierOID), value...))
		information := wrapDER(0x30, append(bytes.Clone(policyDER), wrapDER(0x30, qualifier)...))
		policies := wrapDER(0x30, information)
		fixture := pathWithPolicies(t, base, nil, []x509.OID{policy}, nil,
			func(cert *x509.Certificate) {
				cert.ExtraExtensions = []pkix.Extension{{
					Id: asn1.ObjectIdentifier{2, 5, 29, 32}, Critical: critical, Value: policies,
				}}
			})
		fixture.options.PolicyOIDs = []x509.OID{policy}
		return fixture
	}
	valid := issue(pathUserNoticeQualifierOID, wrapDER(0x30, wrapDER(0x0c, []byte("notice"))), true)
	if _, err := VerifyChain(valid.anchor, valid.path, valid.crls, valid.options); err != nil {
		t.Fatalf("valid critical UserNotice refused: %v", err)
	}
	invalid := issue(pathUserNoticeQualifierOID, wrapDER(0x30, wrapDER(0x0c, bytes.Repeat([]byte("a"), 201))), true)
	if _, err := VerifyChain(invalid.anchor, invalid.path, invalid.crls, invalid.options); !errors.Is(err, ErrChain) {
		t.Fatalf("oversized UserNotice accepted: %v", err)
	}
	tolerated := issue(pathUserNoticeQualifierOID, wrapDER(0x30, wrapDER(0x0c, bytes.Repeat([]byte("a"), 201))), false)
	if _, err := VerifyChain(tolerated.anchor, tolerated.path, tolerated.crls, tolerated.options); err != nil {
		t.Fatalf("oversized noncritical UserNotice refused: %v", err)
	}
	unknownOID := bytes.Clone(pathUserNoticeQualifierOID)
	unknownOID[len(unknownOID)-1] = 0x03
	unknown := issue(unknownOID, wrapDER(0x30, wrapDER(0x0c, []byte("notice"))), true)
	if _, err := VerifyChain(unknown.anchor, unknown.path, unknown.crls, unknown.options); !errors.Is(err, ErrChain) {
		t.Fatalf("unknown critical policy qualifier accepted: %v", err)
	}
}

func TestUserNoticeDERForms(t *testing.T) {
	numbers := wrapDER(0x30, wrapDER(0x02, []byte{1}))
	reference := wrapDER(0x30, append(wrapDER(0x16, []byte("organization")), numbers...))
	for _, notice := range [][]byte{
		wrapDER(0x30, nil),
		wrapDER(0x30, reference),
		wrapDER(0x30, append(bytes.Clone(reference), wrapDER(0x1e, []byte{0, 'O', 0, 'K'})...)),
	} {
		if !pathValidUserNotice(notice) {
			t.Fatal("valid notice form refused")
		}
	}
	for _, notice := range [][]byte{
		wrapDER(0x30, wrapDER(0x1e, []byte{0})),
		wrapDER(0x30, wrapDER(0x1e, []byte{0xd8, 0x00})),
		wrapDER(0x30, wrapDER(0x1a, []byte{0})),
		wrapDER(0x30, append(wrapDER(0x0c, []byte("text")), reference...)),
	} {
		if pathValidUserNotice(notice) {
			t.Fatal("invalid notice form accepted")
		}
	}
}
