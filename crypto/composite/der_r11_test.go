package composite

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"strconv"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func TestFirstOverflowingOIDAndRefusalOrder(t *testing.T) {
	maximum := int(^uint(0) >> 1)
	oid := asn1.ObjectIdentifier{2, maximum - 79, 85, 29, 32, 0}
	if _, err := oidContentLength(oid, testDERLimits); !errors.Is(err, ErrDER) {
		t.Fatalf("first overflowing second arc accepted: %v", err)
	}
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	key, err := Generate(MLDSA44Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	public, err := key.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	good := policyTestCertificate(now)
	issuerDER, err := CreateCertificate(good, nil, public, key, testDERLimits)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := ParseCertificate(issuerDER, testDERLimits)
	if err != nil {
		t.Fatal(err)
	}
	badKey := *key
	badKey.pq = nil
	if _, err := createCertificateWithIssuer(good, issuer.SubjectDER(), nil, public, &badKey, testDERLimits, nil); !errors.Is(err, ErrKey) {
		t.Fatalf("valid certificate did not reach key use: %v", err)
	}
	badOID := *good
	badOID.PolicyIdentifiers = []asn1.ObjectIdentifier{oid}
	if _, err := createCertificateWithIssuer(&badOID, issuer.SubjectDER(), nil, public, &badKey, testDERLimits, nil); !errors.Is(err, ErrDER) {
		t.Fatalf("OID not refused before key use: %v", err)
	}
	for name, change := range map[string]func(*x509.Certificate){
		"extended usage": func(cert *x509.Certificate) {
			cert.UnknownExtKeyUsage = []asn1.ObjectIdentifier{oid}
		},
		"extension": func(cert *x509.Certificate) {
			cert.ExtraExtensions = []pkix.Extension{{Id: oid, Value: []byte{0x05, 0x00}}}
		},
		"name": func(cert *x509.Certificate) {
			cert.Subject.ExtraNames = []pkix.AttributeTypeAndValue{{Type: oid, Value: "overflow"}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			cert := *good
			change(&cert)
			if _, err := createCertificateWithIssuer(&cert, issuer.SubjectDER(), nil, public, &badKey, testDERLimits, nil); !errors.Is(err, ErrDER) {
				t.Fatalf("OID not refused before key use: %v", err)
			}
		})
	}
	badDate := *good
	badDate.NotAfter = badDate.NotBefore.Add(-time.Second)
	if _, err := createCertificateWithIssuer(&badDate, issuer.SubjectDER(), nil, public, &badKey, testDERLimits, nil); !errors.Is(err, ErrDER) {
		t.Fatalf("date not refused before key use: %v", err)
	}
	ski, err := certificateSubjectKeyID(issuer, testDERLimits)
	if err != nil {
		t.Fatal(err)
	}
	goodList := &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: now, NextUpdate: now.Add(time.Hour)}
	if _, err := createRevocationListWithIssuer(goodList, issuer.SubjectDER(), ski, &badKey, testDERLimits); !errors.Is(err, ErrKey) {
		t.Fatalf("valid CRL did not reach key use: %v", err)
	}
	badList := *goodList
	badList.ThisUpdate = time.Time{}
	if _, err := createRevocationListWithIssuer(&badList, issuer.SubjectDER(), ski, &badKey, testDERLimits); !errors.Is(err, ErrDER) {
		t.Fatalf("CRL date not refused before key use: %v", err)
	}
	badList = *goodList
	badList.ExtraExtensions = []pkix.Extension{{Id: oid, Value: []byte{0x05, 0x00}}}
	if _, err := createRevocationListWithIssuer(&badList, issuer.SubjectDER(), ski, &badKey, testDERLimits); !errors.Is(err, ErrDER) {
		t.Fatalf("CRL extension OID not refused before key use: %v", err)
	}
}

func TestRawDateVariantsAcrossProfiles(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	now := time.Now().UTC().Truncate(time.Second)
	zeroDate, err := asn1.Marshal(time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	before, err := asn1.Marshal(now.Add(-2 * time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	for _, profile := range []Profile{MLDSA44Ed25519, MLDSA65P256, MLDSA87P384} {
		t.Run(strconv.Itoa(int(profile)), func(t *testing.T) {
			key, err := Generate(profile)
			if err != nil {
				t.Fatal(err)
			}
			public, err := key.PublicKey()
			if err != nil {
				t.Fatal(err)
			}
			certDER, err := CreateCertificate(policyTestCertificate(now), nil, public, key, testDERLimits)
			if err != nil {
				t.Fatal(err)
			}
			certSigned, err := parseSignedDER(certDER, testDERLimits)
			if err != nil {
				t.Fatal(err)
			}
			badKey := *key
			badKey.pq = nil
			if _, err := MarshalCertificate(certSigned.tbs, &badKey, testDERLimits); !errors.Is(err, ErrKey) {
				t.Fatalf("valid raw certificate did not reach key use: %v", err)
			}
			certFields, err := splitSequence(certSigned.tbs)
			if err != nil {
				t.Fatal(err)
			}
			validity, err := splitSequence(certFields[4].full)
			if err != nil {
				t.Fatal(err)
			}
			for name, pair := range map[string][][]byte{
				"zero begin": {zeroDate, validity[1].full},
				"zero end":   {validity[0].full, zeroDate},
				"inverted":   {validity[0].full, before},
			} {
				t.Run(name, func(t *testing.T) {
					modifiedValidity, err := boundedSequence(testDERLimits, pair...)
					if err != nil {
						t.Fatal(err)
					}
					parts := copyDERFields(certFields)
					parts[4] = modifiedValidity
					tbs, err := boundedSequence(testDERLimits, parts...)
					if err != nil {
						t.Fatal(err)
					}
					if _, err := MarshalCertificate(tbs, &badKey, testDERLimits); !errors.Is(err, ErrDER) {
						t.Fatalf("invalid raw validity signed: %v", err)
					}
					malformed, err := signTBS(tbs, key, testDERLimits)
					if err != nil {
						t.Fatal(err)
					}
					if _, err := ParseCertificate(malformed, testDERLimits); !errors.Is(err, ErrDER) {
						t.Fatalf("invalid signed validity parsed: %v", err)
					}
				})
			}
			issuer, err := x509.ParseCertificate(certDER)
			if err != nil {
				t.Fatal(err)
			}
			crlDER, err := CreateRevocationList(&x509.RevocationList{
				Number: big.NewInt(1), ThisUpdate: now, NextUpdate: now.Add(time.Hour),
				RevokedCertificateEntries: []x509.RevocationListEntry{{
					SerialNumber: big.NewInt(2), RevocationTime: now,
				}},
			}, issuer, key, testDERLimits)
			if err != nil {
				t.Fatal(err)
			}
			crlSigned, err := parseSignedDER(crlDER, testDERLimits)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := MarshalRevocationList(crlSigned.tbs, &badKey, testDERLimits); !errors.Is(err, ErrKey) {
				t.Fatalf("valid raw CRL did not reach key use: %v", err)
			}
			crlFields, err := splitSequence(crlSigned.tbs)
			if err != nil {
				t.Fatal(err)
			}
			entries, err := splitSequence(crlFields[5].full)
			if err != nil {
				t.Fatal(err)
			}
			entryFields, err := splitSequence(entries[0].full)
			if err != nil {
				t.Fatal(err)
			}
			badEntry, err := boundedSequence(testDERLimits, entryFields[0].full, zeroDate)
			if err != nil {
				t.Fatal(err)
			}
			badEntries, err := boundedSequence(testDERLimits, badEntry)
			if err != nil {
				t.Fatal(err)
			}
			for name, change := range map[string]func([][]byte) [][]byte{
				"zero thisUpdate":      func(parts [][]byte) [][]byte { parts[3] = zeroDate; return parts },
				"zero nextUpdate":      func(parts [][]byte) [][]byte { parts[4] = zeroDate; return parts },
				"inverted nextUpdate":  func(parts [][]byte) [][]byte { parts[4] = before; return parts },
				"missing nextUpdate":   func(parts [][]byte) [][]byte { return append(parts[:4], parts[5:]...) },
				"zero revocation date": func(parts [][]byte) [][]byte { parts[5] = badEntries; return parts },
			} {
				t.Run(name, func(t *testing.T) {
					parts := change(copyDERFields(crlFields))
					tbs, err := boundedSequence(testDERLimits, parts...)
					if err != nil {
						t.Fatal(err)
					}
					if _, err := MarshalRevocationList(tbs, &badKey, testDERLimits); !errors.Is(err, ErrDER) {
						t.Fatalf("invalid raw CRL signed: %v", err)
					}
					malformed, err := signTBS(tbs, key, testDERLimits)
					if err != nil {
						t.Fatal(err)
					}
					if _, err := ParseRevocationList(malformed, testDERLimits); !errors.Is(err, ErrDER) {
						t.Fatalf("invalid signed CRL parsed: %v", err)
					}
				})
			}
		})
	}
}

func copyDERFields(fields []derElement) [][]byte {
	parts := make([][]byte, len(fields))
	for i, field := range fields {
		parts[i] = field.full
	}
	return parts
}
