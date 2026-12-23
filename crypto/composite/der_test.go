package composite

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"os"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

var testDERLimits = DERLimits{MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000}

func testCompositeObjects(t *testing.T, profile Profile) ([][]byte, *PrivateKey) {
	t.Helper()
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	key, err := Generate(profile)
	if err != nil {
		t.Fatal(err)
	}
	public, err := key.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	spki, err := MarshalSubjectPublicKeyInfo(public, testDERLimits)
	if err != nil {
		t.Fatal(err)
	}
	_, dummy, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	requestDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "composite.example.invalid"},
	}, dummy)
	if err != nil {
		t.Fatal(err)
	}
	request, err := splitSequence(requestDER)
	if err != nil {
		t.Fatal(err)
	}
	requestInfo, err := splitSequence(request[0].full)
	if err != nil || len(requestInfo) != 4 {
		t.Fatalf("unexpected CSR template: %v", err)
	}
	requestInfoDER, err := sequence(requestInfo[0].full, requestInfo[1].full, spki, requestInfo[3].full)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := MarshalCertificateRequest(requestInfoDER, key, testDERLimits)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "composite CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true, IsCA: true, SubjectKeyId: []byte{1, 2, 3, 4},
	}
	certificateDER, err := x509.CreateCertificate(rand.Reader, template, template, dummy.Public(), dummy)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := splitSequence(certificateDER)
	if err != nil {
		t.Fatal(err)
	}
	tbs, err := splitSequence(certificate[0].full)
	if err != nil || len(tbs) < 7 {
		t.Fatalf("unexpected certificate template: %v", err)
	}
	algorithm, err := algorithmDER(profile)
	if err != nil {
		t.Fatal(err)
	}
	tbs[2].full = algorithm
	tbs[6].full = spki
	var tbsFields [][]byte
	for _, field := range tbs {
		tbsFields = append(tbsFields, field.full)
	}
	compositeTBS, err := sequence(tbsFields...)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := MarshalCertificate(compositeTBS, key, testDERLimits)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := x509.ParseCertificate(certificateDER)
	if err != nil {
		t.Fatal(err)
	}
	crlDER, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(1), ThisUpdate: now, NextUpdate: now.Add(time.Hour),
	}, issuer, dummy)
	if err != nil {
		t.Fatal(err)
	}
	crlFields, err := splitSequence(crlDER)
	if err != nil {
		t.Fatal(err)
	}
	crlTBS, err := splitSequence(crlFields[0].full)
	if err != nil || len(crlTBS) < 4 {
		t.Fatalf("unexpected CRL template: %v", err)
	}
	crlTBS[1].full = algorithm
	var crlParts [][]byte
	for _, field := range crlTBS {
		crlParts = append(crlParts, field.full)
	}
	compositeCRLTBS, err := sequence(crlParts...)
	if err != nil {
		t.Fatal(err)
	}
	crl, err := MarshalRevocationList(compositeCRLTBS, key, testDERLimits)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := MarshalPKCS8PrivateKey(key, testDERLimits)
	if err != nil {
		t.Fatal(err)
	}
	return [][]byte{pkcs8, spki, csr, cert, crl}, key
}

func TestCompositeDERObjects(t *testing.T) {
	for _, profile := range Profiles() {
		if !profile.Available() {
			if _, err := Generate(profile); err == nil {
				t.Fatal("unavailable group accepted")
			}
			continue
		}
		t.Run(profileName(profile), func(t *testing.T) {
			objects, key := testCompositeObjects(t, profile)
			parsedKey, err := ParsePKCS8PrivateKey(objects[0], testDERLimits)
			if err != nil {
				t.Fatal(err)
			}
			encodedKey, err := MarshalPKCS8PrivateKey(parsedKey, testDERLimits)
			if err != nil || !bytes.Equal(objects[0], encodedKey) {
				t.Fatalf("PKCS#8 round trip: %v", err)
			}
			spki, err := ParseSubjectPublicKeyInfo(objects[1], testDERLimits)
			if err != nil || !bytes.Equal(spki.RawDER(), objects[1]) {
				t.Fatalf("SPKI round trip: %v", err)
			}
			csr, err := ParseCertificateRequest(objects[2], testDERLimits)
			if err != nil {
				t.Fatalf("CSR parse: %v", err)
			}
			if err := csr.VerifySignature(csr.SubjectPublicKey()); err != nil {
				t.Fatalf("CSR signature: %v", err)
			}
			cert, err := ParseCertificate(objects[3], testDERLimits)
			if err != nil {
				t.Fatalf("certificate parse: %v", err)
			}
			if err := cert.VerifySignature(cert.SubjectPublicKey()); err != nil {
				t.Fatalf("certificate signature: %v", err)
			}
			crl, err := ParseRevocationList(objects[4], testDERLimits)
			if err != nil {
				t.Fatalf("CRL parse: %v", err)
			}
			public, err := key.PublicKey()
			if err != nil || crl.VerifySignature(public) != nil {
				t.Fatalf("CRL signature: %v", err)
			}
			for i, decoded := range [][]byte{encodedKey, spki.RawDER(), csr.RawDER(), cert.RawDER(), crl.RawDER()} {
				if !bytes.Equal(objects[i], decoded) {
					t.Fatalf("object %d DER changed during parse", i)
				}
			}
		})
	}
}

func profileName(profile Profile) string {
	name, _ := profile.Name()
	return name
}

func TestCompositeDERRefusals(t *testing.T) {
	objects, _ := testCompositeObjects(t, MLDSA44Ed25519)
	parsers := []func([]byte, DERLimits) error{
		func(b []byte, l DERLimits) error { _, e := ParsePKCS8PrivateKey(b, l); return e },
		func(b []byte, l DERLimits) error { _, e := ParseSubjectPublicKeyInfo(b, l); return e },
		func(b []byte, l DERLimits) error { _, e := ParseCertificateRequest(b, l); return e },
		func(b []byte, l DERLimits) error { _, e := ParseCertificate(b, l); return e },
		func(b []byte, l DERLimits) error { _, e := ParseRevocationList(b, l); return e },
	}
	for i, object := range objects {
		parse := parsers[i]
		for length := 0; length < len(object); length++ {
			if parse(object[:length], testDERLimits) == nil {
				t.Fatalf("object %d accepted truncation at %d", i, length)
			}
		}
		if parse(append(append([]byte(nil), object...), 0), testDERLimits) == nil {
			t.Fatalf("object %d accepted trailing byte", i)
		}
		short := testDERLimits
		short.MaxBytes = len(object) - 1
		if parse(object, short) == nil {
			t.Fatalf("object %d accepted over-limit size", i)
		}
		badLength := append([]byte(nil), object...)
		if badLength[1]&0x80 != 0 {
			badLength = append(badLength[:2], append([]byte{0}, badLength[2:]...)...)
			badLength[1]++
			if parse(badLength, testDERLimits) == nil {
				t.Fatalf("object %d accepted nonminimal length", i)
			}
		}
	}
}

func TestCompositeDERWrongOIDAndParameters(t *testing.T) {
	objects, _ := testCompositeObjects(t, MLDSA44Ed25519)
	parsers := []func([]byte, DERLimits) error{
		func(b []byte, l DERLimits) error { _, e := ParsePKCS8PrivateKey(b, l); return e },
		func(b []byte, l DERLimits) error { _, e := ParseSubjectPublicKeyInfo(b, l); return e },
		func(b []byte, l DERLimits) error { _, e := ParseCertificateRequest(b, l); return e },
		func(b []byte, l DERLimits) error { _, e := ParseCertificate(b, l); return e },
		func(b []byte, l DERLimits) error { _, e := ParseRevocationList(b, l); return e },
	}
	for i, object := range objects {
		mutated := append([]byte(nil), object...)
		oid := []byte{0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x27}
		position := bytes.Index(mutated, oid)
		if position < 0 {
			t.Fatalf("object %d has no expected OID", i)
		}
		mutated[position+len(oid)-1] = 0x7f
		if parsers[i](mutated, testDERLimits) == nil {
			t.Fatalf("object %d accepted unknown OID", i)
		}
	}
	spki, err := splitSequence(objects[1])
	if err != nil {
		t.Fatal(err)
	}
	algorithmFields, err := splitSequence(spki[0].full)
	if err != nil {
		t.Fatal(err)
	}
	withParameters, err := sequence(algorithmFields[0].full, []byte{0x05, 0x00})
	if err != nil {
		t.Fatal(err)
	}
	spkiWithParameters, err := sequence(withParameters, spki[1].full)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseSubjectPublicKeyInfo(spkiWithParameters, testDERLimits); err == nil {
		t.Fatal("accepted AlgorithmIdentifier parameters")
	}
}

func TestCompositePKCS8OptionalPublicKey(t *testing.T) {
	objects, key := testCompositeObjects(t, MLDSA65P256)
	parts, err := splitSequence(objects[0])
	if err != nil {
		t.Fatal(err)
	}
	public, err := key.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	optional := wrapDER(0x81, append([]byte{0}, public.Bytes()...))
	version1, err := sequence([]byte{0x02, 0x01, 0x01}, parts[1].full, parts[2].full, optional)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParsePKCS8PrivateKey(version1, testDERLimits); err != nil {
		t.Fatalf("valid optional public key: %v", err)
	}
	broken := append([]byte(nil), version1...)
	broken[len(broken)-1] ^= 1
	if _, err := ParsePKCS8PrivateKey(broken, testDERLimits); err == nil {
		t.Fatal("accepted private/public mismatch")
	}
	wrongVersion, err := sequence(parts[0].full, parts[1].full, parts[2].full, optional)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParsePKCS8PrivateKey(wrongVersion, testDERLimits); err == nil {
		t.Fatal("accepted optional public key with version zero")
	}
}

func FuzzCompositeDER(f *testing.F) {
	f.Add([]byte{0x30, 0x00})
	f.Add([]byte{0x30, 0x80, 0, 0})
	f.Add([]byte{0x30, 0x81, 0x00})
	f.Add([]byte{0x03, 0x02, 0x01, 0x01})
	if mldsa.Supported {
		publicFixture, err := os.ReadFile("testdata/rfc10073-certificate-public.json")
		if err != nil {
			f.Fatal(err)
		}
		var fixture struct {
			Tests []struct {
				Certificate string `json:"x5c"`
				PublicKey   string `json:"pk"`
			} `json:"tests"`
		}
		if err := json.Unmarshal(publicFixture, &fixture); err != nil || len(fixture.Tests) != 1 {
			f.Fatal("invalid public RFC fixture")
		}
		certificate, err := base64.StdEncoding.DecodeString(fixture.Tests[0].Certificate)
		if err != nil {
			f.Fatal(err)
		}
		publicBytes, err := base64.StdEncoding.DecodeString(fixture.Tests[0].PublicKey)
		if err != nil {
			f.Fatal(err)
		}
		public, err := ParsePublicKey(MLDSA44Ed25519, publicBytes)
		if err != nil {
			f.Fatal(err)
		}
		spki, err := MarshalSubjectPublicKeyInfo(public, testDERLimits)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(certificate)
		f.Add(spki)
		key, err := Generate(MLDSA65P256)
		if err != nil {
			f.Fatal(err)
		}
		request, err := CreateCertificateRequest(&x509.CertificateRequest{
			Subject: pkix.Name{CommonName: "fuzz.example.invalid"},
		}, key, testDERLimits)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(request)
		public, err = key.PublicKey()
		if err != nil {
			f.Fatal(err)
		}
		now := time.Now().UTC().Truncate(time.Second)
		certDER, err := CreateCertificate(&x509.Certificate{
			SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fuzz CA"},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			BasicConstraintsValid: true, IsCA: true, SubjectKeyId: []byte{1, 2, 3},
		}, nil, public, key, testDERLimits)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(certDER)
		parsed, err := ParseCertificate(certDER, testDERLimits)
		if err != nil {
			f.Fatal(err)
		}
		metadata, err := parsed.Metadata()
		if err != nil {
			f.Fatal(err)
		}
		crl, err := CreateRevocationList(&x509.RevocationList{
			Number: big.NewInt(1), ThisUpdate: now, NextUpdate: now.Add(time.Hour),
		}, metadata, key, testDERLimits)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(crl)
	}
	f.Fuzz(func(t *testing.T, input []byte) {
		if len(input) > 16*1024 {
			t.Skip()
		}
		limits := DERLimits{MaxBytes: 16 * 1024, MaxDepth: 16, MaxElements: 256}
		_, _ = ParsePKCS8PrivateKey(input, limits)
		if decoded, err := ParseSubjectPublicKeyInfo(input, limits); err == nil && !bytes.Equal(input, decoded.RawDER()) {
			t.Fatal("SPKI DER changed")
		}
		if decoded, err := ParseCertificateRequest(input, limits); err == nil && !bytes.Equal(input, decoded.RawDER()) {
			t.Fatal("CSR DER changed")
		}
		if decoded, err := ParseCertificate(input, limits); err == nil && !bytes.Equal(input, decoded.RawDER()) {
			t.Fatal("certificate DER changed")
		}
		if decoded, err := ParseRevocationList(input, limits); err == nil && !bytes.Equal(input, decoded.RawDER()) {
			t.Fatal("CRL DER changed")
		}
	})
}

func TestDERMalformedCorpus(t *testing.T) {
	corpus := [][]byte{
		{0x30, 0x00},
		{0x30, 0x80, 0, 0},
		{0x30, 0x81, 0x00},
		{0x03, 0x02, 0x01, 0x01},
		{0x30, 0x02, 0x02, 0x00},
		{0x30, 0x04, 0x02, 0x02, 0x00, 0x01},
		{0x30, 0x03, 0x03, 0x01, 0x01},
	}
	for i, input := range corpus {
		if err := validateDER(input, testDERLimits); err == nil && i >= 1 {
			t.Fatalf("malformed DER corpus item %d accepted", i)
		}
	}
}
