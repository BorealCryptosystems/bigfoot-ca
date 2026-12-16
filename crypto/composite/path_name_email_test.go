package composite

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func TestSmtpUTF8MailboxGeneralName(t *testing.T) {
	// RFC 8398 Appendix B, id-on-SmtpUTF8Mailbox.
	encoded, err := hex.DecodeString("a022060a2b060105050700120809a0140c12e88081e5b8ab406578616d706c652e636f6d")
	if err != nil {
		t.Fatal(err)
	}
	fields, err := readPathNames(wrapDER(0x30, encoded), testDERLimits)
	if err != nil || len(fields) != 1 || fields[0].tag != 0x81 ||
		string(fields[0].value) != "\u8001\u5e2b@example.com" {
		t.Fatalf("RFC 8398 name refused: %v, %+v", err, fields)
	}
	if !pathNameMatches(fields[0], pathName{tag: 0x81, value: []byte("example.com")}) {
		t.Fatal("SMTP UTF8 mailbox escaped its email domain constraint")
	}
	if pathNameMatches(fields[0], pathName{tag: 0x81, value: []byte("other.com")}) {
		t.Fatal("SMTP UTF8 mailbox matched unrelated domain")
	}
	for _, changed := range [][]byte{
		bytes.Replace(bytes.Clone(encoded), pathSmtpUTF8MailboxOID, []byte{0x06, 0x0a, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x00, 0x12, 0x08, 0x08}, 1),
		bytes.Replace(bytes.Clone(encoded), []byte{0x0c, 0x12}, []byte{0x13, 0x12}, 1),
		bytes.Replace(bytes.Clone(encoded), []byte{0xe8, 0x80, 0x81}, []byte{0xff, 0x80, 0x81}, 1),
	} {
		if _, err := readPathNames(wrapDER(0x30, changed), testDERLimits); err == nil {
			t.Fatal("malformed SMTP UTF8 name accepted")
		}
	}
}

func TestVerifyChainSmtpUTF8MailboxConstraint(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	fixture := newTestPath(t, MLDSA44Ed25519)
	now := fixture.options.Time
	constraint := wrapDER(0x30, wrapDER(0xa0,
		wrapDER(0x30, wrapDER(0x81, []byte("example.com")))))
	intermediateDER, err := CreateCertificateFromIssuer(&x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "path intermediate"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(12 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtraExtensions: []pkix.Extension{{
			Id: asn1.ObjectIdentifier{2, 5, 29, 30}, Critical: true, Value: constraint,
		}},
	}, fixture.root, mustPublic(t, fixture.intermediateKey), fixture.rootKey, fixture.options.DERLimits)
	if err != nil {
		t.Fatal(err)
	}
	intermediate, err := ParseCertificate(intermediateDER, fixture.options.DERLimits)
	if err != nil {
		t.Fatal(err)
	}
	fixture.path[0] = intermediateDER
	issue := func(mailbox string) []byte {
		t.Helper()
		key, err := Generate(MLDSA44Ed25519)
		if err != nil {
			t.Fatal(err)
		}
		otherName := wrapDER(0xa0, append(
			bytes.Clone(pathSmtpUTF8MailboxOID),
			wrapDER(0xa0, wrapDER(0x0c, []byte(mailbox)))...,
		))
		leaf, err := CreateCertificateFromIssuer(&x509.Certificate{
			SerialNumber: big.NewInt(3),
			Subject:      pkix.Name{CommonName: "service"},
			NotBefore:    now.Add(-time.Hour),
			NotAfter:     now.Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			ExtraExtensions: []pkix.Extension{{
				Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: wrapDER(0x30, otherName),
			}},
		}, intermediate, mustPublic(t, key), fixture.intermediateKey, fixture.options.DERLimits)
		if err != nil {
			t.Fatal(err)
		}
		return leaf
	}
	fixture.path[1] = issue("é@example.com")
	if _, err := VerifyChain(fixture.anchor, fixture.path, fixture.crls, fixture.options); err != nil {
		t.Fatalf("permitted SMTP UTF8 mailbox refused: %v", err)
	}
	fixture.path[1] = issue("é@other.test")
	if _, err := VerifyChain(fixture.anchor, fixture.path, fixture.crls, fixture.options); !errors.Is(err, ErrChain) {
		t.Fatalf("SMTP UTF8 mailbox escaped constraint: %v", err)
	}
}

func TestInternationalizedMailboxAndConstraints(t *testing.T) {
	for _, accepted := range []string{
		"user@example.com",
		"user@xn--bcher-kva.example",
	} {
		if !pathValidMailbox(accepted, false) {
			t.Errorf("ASCII mailbox refused: %q", accepted)
		}
	}
	for _, accepted := range []string{
		"é@example.com",
		"é@xn--bcher-kva.example",
	} {
		if !pathValidMailbox(accepted, true) {
			t.Errorf("internationalized mailbox refused: %q", accepted)
		}
	}
	for _, rejected := range []string{
		"user@bücher.example",
		"user@example..com",
		"user@xn--.example",
		"user@example.com> (comment)",
	} {
		if pathValidMailbox(rejected, false) {
			t.Errorf("invalid ASCII mailbox accepted: %q", rejected)
		}
	}
	if pathValidMailbox("user@example.com", true) || pathValidMailbox("é@bücher.example", true) {
		t.Fatal("incorrect SMTP UTF8 mailbox form accepted")
	}
	mailboxConstraint := wrapDER(0x30, wrapDER(0xa0,
		wrapDER(0x30, wrapDER(0x81, []byte("user@example.com")))))
	if _, err := readPathNameConstraints(mailboxConstraint, testDERLimits); err == nil {
		t.Fatal("mailbox-specific constraint removed by RFC 9549 was accepted")
	}
	if !validPathName(0x82, []byte("xn--bcher-kva.example"), false) ||
		validPathName(0x82, []byte("xn--.example"), false) {
		t.Fatal("A-label validation mismatch")
	}
}
