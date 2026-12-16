package composite

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func TestPathCRLDeltaAndIndirectEntries(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	for _, profile := range []Profile{MLDSA44Ed25519, MLDSA65P256, MLDSA87P384} {
		t.Run(profileName(profile), func(t *testing.T) {
			fixture := newTestPath(t, profile)
			deltaNumber, err := asn1.Marshal(big.NewInt(4))
			if err != nil {
				t.Fatal(err)
			}
			delta, err := CreateRevocationListFromIssuer(&x509.RevocationList{
				Number:     big.NewInt(5),
				ThisUpdate: fixture.options.Time.Add(-time.Minute),
				NextUpdate: fixture.options.Time.Add(time.Hour),
				ExtraExtensions: []pkix.Extension{{
					Id: asn1.ObjectIdentifier{2, 5, 29, 27}, Critical: true, Value: deltaNumber,
				}},
				RevokedCertificateEntries: []x509.RevocationListEntry{{
					SerialNumber: big.NewInt(3), RevocationTime: fixture.options.Time.Add(-time.Minute),
					ReasonCode: 8,
				}},
			}, fixture.intermediate, fixture.intermediateKey, fixture.options.DERLimits)
			if err != nil {
				t.Fatal(err)
			}
			view, err := readPathCRL(delta, fixture.options)
			if err != nil || view.deltaBase == nil || view.deltaBase.Int64() != 4 ||
				view.number.Int64() != 5 {
				t.Fatalf("delta metadata lost: %+v, %v", view, err)
			}
			entry, found := view.hasEntry(fixture.intermediate.SubjectDER(), []byte{0x02, 0x01, 0x03})
			if !found || entry.reason != 8 {
				t.Fatalf("delta removal lost: %+v, %v", entry, found)
			}
			if err := checkDirectCRL(delta, pathCertificate{}, pathCertificate{}, fixture.intermediate, fixture.options); !errors.Is(err, ErrChain) {
				t.Fatalf("legacy direct CRL check accepted delta: %v", err)
			}
			issuerName := wrapDER(0x30, wrapDER(0xa4, fixture.root.SubjectDER()))
			issuerExtension := pkix.Extension{
				Id: asn1.ObjectIdentifier{2, 5, 29, 29}, Critical: true, Value: issuerName,
			}
			idp, err := sequence(wrapDER(0x84, []byte{0xff}))
			if err != nil {
				t.Fatal(err)
			}
			indirect, err := CreateRevocationListFromIssuer(&x509.RevocationList{
				Number:     big.NewInt(6),
				ThisUpdate: fixture.options.Time.Add(-time.Minute),
				NextUpdate: fixture.options.Time.Add(time.Hour),
				ExtraExtensions: []pkix.Extension{{
					Id: asn1.ObjectIdentifier{2, 5, 29, 28}, Critical: true, Value: idp,
				}},
				RevokedCertificateEntries: []x509.RevocationListEntry{
					{SerialNumber: big.NewInt(7), RevocationTime: fixture.options.Time.Add(-time.Minute), ExtraExtensions: []pkix.Extension{issuerExtension}},
					{SerialNumber: big.NewInt(8), RevocationTime: fixture.options.Time.Add(-time.Minute)},
				},
			}, fixture.intermediate, fixture.intermediateKey, fixture.options.DERLimits)
			if err != nil {
				t.Fatal(err)
			}
			view, err = readPathCRL(indirect, fixture.options)
			if err != nil || view.idp == nil || !view.idp.indirect {
				t.Fatalf("indirect metadata lost: %+v, %v", view, err)
			}
			if _, found := view.hasEntry(fixture.root.SubjectDER(), []byte{0x02, 0x01, 0x08}); !found {
				t.Fatal("certificateIssuer did not propagate")
			}
			if _, found := view.hasEntry(fixture.intermediate.SubjectDER(), []byte{0x02, 0x01, 0x08}); found {
				t.Fatal("certificateIssuer crossed into CRL issuer")
			}
		})
	}
}

func TestPathCRLRejectsUnboundDelta(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	fixture := newTestPath(t, MLDSA44Ed25519)
	for _, critical := range []bool{false, true} {
		baseNumber, err := asn1.Marshal(big.NewInt(7))
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := CreateRevocationListFromIssuer(&x509.RevocationList{
			Number:     big.NewInt(7),
			ThisUpdate: fixture.options.Time.Add(-time.Minute),
			NextUpdate: fixture.options.Time.Add(time.Hour),
			ExtraExtensions: []pkix.Extension{{
				Id: asn1.ObjectIdentifier{2, 5, 29, 27}, Critical: critical, Value: baseNumber,
			}},
		}, fixture.intermediate, fixture.intermediateKey, fixture.options.DERLimits)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := readPathCRL(encoded, fixture.options); !errors.Is(err, ErrChain) {
			t.Fatalf("accepted delta with invalid indicator, critical=%v: %v", critical, err)
		}
	}
}
