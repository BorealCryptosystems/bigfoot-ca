package composite

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

// FuzzCompositeConstructors exercises real signers and parsers across all
// three signed object constructors with bounded, untrusted template fields.
func FuzzCompositeConstructors(f *testing.F) {
	f.Add([]byte("seed"))
	f.Add([]byte{0, 0xff, 0x80, 0x7f})
	f.Add([]byte{2})
	f.Add([]byte{3})
	f.Add([]byte{0x81})
	f.Add([]byte{0x82})
	f.Add([]byte{0x83})
	f.Add([]byte{0x93})
	f.Add([]byte{0xa3})
	if !mldsa.Supported {
		f.Skip("composite requires Go 1.27")
	}
	now := time.Unix(1_700_000_000, 0).UTC()
	fixtures := make([]struct {
		key    *PrivateKey
		public *PublicKey
		issuer *x509.Certificate
	}, 0, 3)
	for _, profile := range []Profile{MLDSA44Ed25519, MLDSA65P256, MLDSA87P384} {
		key, err := Generate(profile)
		if err != nil {
			f.Fatal(err)
		}
		public, err := key.PublicKey()
		if err != nil {
			f.Fatal(err)
		}
		issuerDER, err := CreateCertificate(policyTestCertificate(now), nil, public, key, testDERLimits)
		if err != nil {
			f.Fatal(err)
		}
		issuer, err := x509.ParseCertificate(issuerDER)
		if err != nil {
			f.Fatal(err)
		}
		fixtures = append(fixtures, struct {
			key    *PrivateKey
			public *PublicKey
			issuer *x509.Certificate
		}{key: key, public: public, issuer: issuer})
	}
	limits := testDERLimits
	limits.MaxBytes = 16 << 10
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1024 {
			return
		}
		selector := byte(0)
		if len(data) > 0 {
			selector = data[0]
		}
		text := ""
		if len(data) > 1 {
			text = string(data[1:])
		}
		if selector&0x80 != 0 {
			text = "oid-boundary"
		}
		fixture := fixtures[int(selector)%len(fixtures)]
		request := &x509.CertificateRequest{
			Subject:  pkix.Name{CommonName: text},
			DNSNames: []string{text},
		}
		if selector&1 != 0 {
			request.Attributes = []pkix.AttributeTypeAndValueSET{{
				Type: asn1.ObjectIdentifier{2, fuzzSecondOIDArc(selector), 3},
				Value: [][]pkix.AttributeTypeAndValue{{{
					Type: asn1.ObjectIdentifier{1, 2, 3, 4}, Value: "value",
				}}},
			}}
		}
		csrDER, csrErr := CreateCertificateRequest(request, fixture.key, limits)
		if selector == 0x93 || selector == 0xa3 {
			if !errors.Is(csrErr, ErrDER) {
				t.Fatalf("overflowing CSR OID not refused as DER: %v", csrErr)
			}
		}
		if (selector == 0x81 || selector == 0x83) && csrErr != nil {
			t.Fatalf("valid boundary CSR did not reach signed output: %v", csrErr)
		}
		if csrErr == nil {
			parsed, err := ParseCertificateRequest(csrDER, limits)
			if err != nil || parsed.VerifySignature(fixture.public) != nil {
				t.Fatalf("CSR round trip: %v", err)
			}
			if len(request.Attributes) != 0 {
				oid := request.Attributes[0].Type
				expected := fuzzOIDDER(oid)
				found := false
				for _, attribute := range parsed.Attributes() {
					found = found || bytes.Equal(attribute.OID, expected)
				}
				if !found {
					t.Fatal("signed CSR attribute OID differs from template")
				}
			}
		}
		certificate := policyTestCertificate(now)
		certificate.Subject.CommonName = text
		certificate.UnknownExtKeyUsage = []asn1.ObjectIdentifier{{1, 2, 3, int(selector)}}
		if selector&2 != 0 {
			certificate.Policies = nil
			certificate.PolicyIdentifiers = []asn1.ObjectIdentifier{{2, fuzzSecondOIDArc(selector), 3}}
		}
		certDER, certErr := CreateCertificate(certificate, nil, fixture.public, fixture.key, limits)
		if selector == 0x93 || selector == 0xa3 {
			if !errors.Is(certErr, ErrDER) {
				t.Fatalf("overflowing certificate OID not refused as DER: %v", certErr)
			}
		}
		if (selector == 0x82 || selector == 0x83) && certErr != nil {
			t.Fatalf("valid boundary certificate did not reach signed output: %v", certErr)
		}
		if certErr == nil {
			parsed, err := ParseCertificate(certDER, limits)
			if err != nil || parsed.VerifySignature(fixture.public) != nil {
				t.Fatalf("certificate round trip: %v", err)
			}
			if len(certificate.PolicyIdentifiers) != 0 {
				oid := certificate.PolicyIdentifiers[0]
				expected := fuzzOIDDER(oid)
				found := false
				for _, extension := range parsed.Extensions() {
					if !bytes.Equal(extension.OID, []byte{0x06, 0x03, 0x55, 0x1d, 0x20}) {
						continue
					}
					policies, err := splitSequence(extension.Value)
					if err != nil || len(policies) != 1 {
						t.Fatalf("signed policy list: %v", err)
					}
					fields, err := splitSequence(policies[0].full)
					if err != nil || len(fields) == 0 {
						t.Fatalf("signed policy fields: %v", err)
					}
					found = bytes.Equal(fields[0].full, expected)
				}
				if !found {
					t.Fatal("signed certificate policy OID differs from template")
				}
			}
		}
		list := &x509.RevocationList{
			Number:     big.NewInt(1),
			ThisUpdate: now,
			NextUpdate: now.Add(time.Hour),
			ExtraExtensions: []pkix.Extension{{
				Id:    asn1.ObjectIdentifier{1, 2, 3, 4},
				Value: append([]byte{0x04, 0x00}, data...),
			}},
			RevokedCertificateEntries: []x509.RevocationListEntry{{
				SerialNumber:   big.NewInt(2),
				RevocationTime: now,
				ReasonCode:     int(selector % 12),
			}},
		}
		if der, err := CreateRevocationList(list, fixture.issuer, fixture.key, limits); err == nil {
			parsed, err := ParseRevocationList(der, limits)
			if err != nil || parsed.VerifySignature(fixture.public) != nil {
				t.Fatalf("CRL round trip: %v", err)
			}
		}
	})
}

func fuzzSecondOIDArc(selector byte) int {
	switch selector & 0xf0 {
	case 0x40:
		return -1
	case 0x80:
		return int(^uint(0)>>1) - 80
	case 0x90:
		return int(^uint(0)>>1) - 79
	case 0xa0:
		return int(^uint(0) >> 1)
	default:
		return int(selector)
	}
}

// fuzzOIDDER encodes the expected identifier independently of the Go ASN.1
// encoder used by the product. Fuzz templates here use at most three arcs.
func fuzzOIDDER(oid asn1.ObjectIdentifier) []byte {
	if len(oid) < 2 || oid[0] < 0 || oid[0] > 2 || oid[1] < 0 ||
		oid[0] < 2 && oid[1] >= 40 {
		return nil
	}
	content := fuzzBase128(uint64(oid[0])*40 + uint64(oid[1]))
	for _, arc := range oid[2:] {
		if arc < 0 {
			return nil
		}
		content = append(content, fuzzBase128(uint64(arc))...)
	}
	if len(content) >= 128 {
		return nil
	}
	return append([]byte{0x06, byte(len(content))}, content...)
}

func fuzzBase128(value uint64) []byte {
	var encoded [10]byte
	index := len(encoded) - 1
	encoded[index] = byte(value & 0x7f)
	for value >>= 7; value != 0; value >>= 7 {
		index--
		encoded[index] = byte(value&0x7f) | 0x80
	}
	return append([]byte(nil), encoded[index:]...)
}
