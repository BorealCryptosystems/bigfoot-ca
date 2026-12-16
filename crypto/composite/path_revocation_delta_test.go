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

func directTestEvidence(crls [][]byte) []RevocationSet {
	result := make([]RevocationSet, len(crls))
	for i, crl := range crls {
		result[i] = RevocationSet{Proofs: []RevocationProof{
			DirectCRLProof{CompleteDER: crl},
		}}
	}
	return result
}

func TestVerifyChainWithDirectProofs(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	for _, profile := range []Profile{MLDSA44Ed25519, MLDSA65P256, MLDSA87P384} {
		t.Run(profileName(profile), func(t *testing.T) {
			fixture := newTestPath(t, profile)
			chain, err := VerifyChainWithRevocation(fixture.anchor, fixture.path,
				directTestEvidence(fixture.crls), fixture.options)
			if err != nil || len(chain) != 3 {
				t.Fatalf("direct proof rejected: %v", err)
			}
			pointer := directTestEvidence(fixture.crls)
			pointer[0].Proofs[0] = &DirectCRLProof{CompleteDER: fixture.crls[0]}
			if _, err := VerifyChainWithRevocation(fixture.anchor, fixture.path,
				pointer, fixture.options); err != nil {
				t.Fatalf("pointer direct proof rejected: %v", err)
			}
			pointer[0].Proofs[0] = (*DirectCRLProof)(nil)
			if _, err := VerifyChainWithRevocation(fixture.anchor, fixture.path,
				pointer, fixture.options); !errors.Is(err, ErrChain) {
				t.Fatalf("nil direct proof accepted: %v", err)
			}
			missing := directTestEvidence(fixture.crls)
			missing[1].Proofs = nil
			if _, err := VerifyChainWithRevocation(fixture.anchor, fixture.path,
				missing, fixture.options); !errors.Is(err, ErrChain) {
				t.Fatalf("missing proof accepted: %v", err)
			}
		})
	}
}

func TestVerifyChainWithDeltaProofs(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	for _, profile := range []Profile{MLDSA44Ed25519, MLDSA65P256, MLDSA87P384} {
		t.Run(profileName(profile), func(t *testing.T) {
			fixture := newTestPath(t, profile)
			now := fixture.options.Time
			base, err := CreateRevocationListFromIssuer(&x509.RevocationList{
				Number:     big.NewInt(9),
				ThisUpdate: now.Add(-time.Hour),
				NextUpdate: now.Add(time.Hour),
				RevokedCertificateEntries: []x509.RevocationListEntry{{
					SerialNumber: big.NewInt(3), RevocationTime: now.Add(-time.Hour),
					ReasonCode: 6,
				}},
			}, fixture.intermediate, fixture.intermediateKey, fixture.options.DERLimits)
			if err != nil {
				t.Fatal(err)
			}
			makeDelta := func(baseNumber int64, reason int) []byte {
				t.Helper()
				indicator, err := asn1.Marshal(big.NewInt(baseNumber))
				if err != nil {
					t.Fatal(err)
				}
				result, err := CreateRevocationListFromIssuer(&x509.RevocationList{
					Number:     big.NewInt(10),
					ThisUpdate: now.Add(-time.Minute),
					NextUpdate: now.Add(time.Hour),
					ExtraExtensions: []pkix.Extension{{
						Id: asn1.ObjectIdentifier{2, 5, 29, 27}, Critical: true, Value: indicator,
					}},
					RevokedCertificateEntries: []x509.RevocationListEntry{{
						SerialNumber: big.NewInt(3), RevocationTime: now.Add(-time.Minute),
						ReasonCode: reason,
					}},
				}, fixture.intermediate, fixture.intermediateKey, fixture.options.DERLimits)
				if err != nil {
					t.Fatal(err)
				}
				return result
			}
			fixture.options.MaxCRLs = 3
			evidence := directTestEvidence(fixture.crls)
			evidence[1] = RevocationSet{Proofs: []RevocationProof{
				DirectCRLProof{CompleteDER: base, DeltaDER: makeDelta(9, 8)},
			}}
			if _, err := VerifyChainWithRevocation(fixture.anchor, fixture.path,
				evidence, fixture.options); err != nil {
				t.Fatalf("delta hold release rejected: %v", err)
			}
			exportExtendedInterop(t, profile, "delta", map[string][]byte{
				"root.der": fixture.anchor, "intermediate.der": fixture.path[0],
				"leaf.der": fixture.path[1], "root.crl": fixture.crls[0],
				"base.crl": base, "delta.crl": evidence[1].Proofs[0].(DirectCRLProof).DeltaDER,
			})
			for _, change := range []struct {
				name  string
				proof DirectCRLProof
			}{
				{name: "base alone", proof: DirectCRLProof{CompleteDER: base}},
				{name: "new revocation", proof: DirectCRLProof{CompleteDER: base, DeltaDER: makeDelta(9, 1)}},
				{name: "future base", proof: DirectCRLProof{CompleteDER: base, DeltaDER: makeDelta(11, 8)}},
			} {
				t.Run(change.name, func(t *testing.T) {
					evidence[1].Proofs[0] = change.proof
					if _, err := VerifyChainWithRevocation(fixture.anchor, fixture.path,
						evidence, fixture.options); !errors.Is(err, ErrChain) {
						t.Fatalf("invalid delta state accepted: %v", err)
					}
				})
			}
			compromisedBase, err := CreateRevocationListFromIssuer(&x509.RevocationList{
				Number:     big.NewInt(9),
				ThisUpdate: now.Add(-time.Hour),
				NextUpdate: now.Add(time.Hour),
				RevokedCertificateEntries: []x509.RevocationListEntry{{
					SerialNumber: big.NewInt(3), RevocationTime: now.Add(-time.Hour),
					ReasonCode: 1,
				}},
			}, fixture.intermediate, fixture.intermediateKey, fixture.options.DERLimits)
			if err != nil {
				t.Fatal(err)
			}
			evidence[1].Proofs[0] = DirectCRLProof{
				CompleteDER: compromisedBase,
				DeltaDER:    makeDelta(9, 8),
			}
			if _, err := VerifyChainWithRevocation(fixture.anchor, fixture.path,
				evidence, fixture.options); !errors.Is(err, ErrChain) {
				t.Fatalf("delta removed permanent revocation: %v", err)
			}
			indicator, err := asn1.Marshal(big.NewInt(9))
			if err != nil {
				t.Fatal(err)
			}
			mismatchScope, err := CreateRevocationListFromIssuer(&x509.RevocationList{
				Number:     big.NewInt(10),
				ThisUpdate: now.Add(-time.Minute),
				NextUpdate: now.Add(time.Hour),
				ExtraExtensions: []pkix.Extension{
					{Id: asn1.ObjectIdentifier{2, 5, 29, 27}, Critical: true, Value: indicator},
					{Id: asn1.ObjectIdentifier{2, 5, 29, 28}, Critical: true,
						Value: testCRLIssuingPoint(t, "https://ca.example.test/delta", nil, false)},
				},
				RevokedCertificateEntries: []x509.RevocationListEntry{{
					SerialNumber: big.NewInt(3), RevocationTime: now.Add(-time.Minute),
					ReasonCode: 8,
				}},
			}, fixture.intermediate, fixture.intermediateKey, fixture.options.DERLimits)
			if err != nil {
				t.Fatal(err)
			}
			evidence[1].Proofs[0] = DirectCRLProof{CompleteDER: base, DeltaDER: mismatchScope}
			if _, err := VerifyChainWithRevocation(fixture.anchor, fixture.path,
				evidence, fixture.options); !errors.Is(err, ErrChain) {
				t.Fatalf("delta with different IDP accepted: %v", err)
			}
		})
	}
}

func TestDeltaRemoveRequiresHoldCoverage(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	const uriFirst = "https://ca.example.test/first-reasons"
	const uriSecond = "https://ca.example.test/other-reasons"
	const uriFull = "https://ca.example.test/all-reasons"
	firstReasons := []byte{2, 0x7c}
	secondReasons := []byte{7, 0x03, 0x80}
	for _, profile := range []Profile{MLDSA44Ed25519, MLDSA65P256, MLDSA87P384} {
		t.Run(profileName(profile), func(t *testing.T) {
			fixture := newTestPath(t, profile)
			fixture.path[1] = testLeafWithCRLPoints(t, fixture,
				testCRLDistributionPoint(t, uriFull, nil, nil),
				testCRLDistributionPoint(t, uriFirst, firstReasons, nil),
				testCRLDistributionPoint(t, uriSecond, secondReasons, nil))
			idpFirst := testCRLIssuingPoint(t, uriFirst, firstReasons, false)
			base, err := CreateRevocationListFromIssuer(&x509.RevocationList{
				Number:     big.NewInt(9),
				ThisUpdate: fixture.options.Time.Add(-time.Hour),
				NextUpdate: fixture.options.Time.Add(time.Hour),
				ExtraExtensions: []pkix.Extension{{
					Id: asn1.ObjectIdentifier{2, 5, 29, 28}, Critical: true, Value: idpFirst,
				}},
				RevokedCertificateEntries: []x509.RevocationListEntry{{
					SerialNumber:   big.NewInt(3),
					RevocationTime: fixture.options.Time.Add(-time.Hour),
					ReasonCode:     6,
				}},
			}, fixture.intermediate, fixture.intermediateKey, fixture.options.DERLimits)
			if err != nil {
				t.Fatal(err)
			}
			indicator, err := asn1.Marshal(big.NewInt(9))
			if err != nil {
				t.Fatal(err)
			}
			delta, err := CreateRevocationListFromIssuer(&x509.RevocationList{
				Number:     big.NewInt(10),
				ThisUpdate: fixture.options.Time.Add(-time.Minute),
				NextUpdate: fixture.options.Time.Add(time.Hour),
				ExtraExtensions: []pkix.Extension{
					{Id: asn1.ObjectIdentifier{2, 5, 29, 27}, Critical: true, Value: indicator},
					{Id: asn1.ObjectIdentifier{2, 5, 29, 28}, Critical: true, Value: idpFirst},
				},
				RevokedCertificateEntries: []x509.RevocationListEntry{{
					SerialNumber:   big.NewInt(3),
					RevocationTime: fixture.options.Time.Add(-time.Minute),
					ReasonCode:     8,
				}},
			}, fixture.intermediate, fixture.intermediateKey, fixture.options.DERLimits)
			if err != nil {
				t.Fatal(err)
			}
			second := testScopedCRL(t, fixture, 11,
				testCRLIssuingPoint(t, uriSecond, secondReasons, false), false)
			fixture.options.MaxCRLs = 4
			evidence := directTestEvidence(fixture.crls)
			evidence[1] = RevocationSet{Proofs: []RevocationProof{
				DirectCRLProof{CompleteDER: base, DeltaDER: delta},
				DirectCRLProof{CompleteDER: second},
			}}
			if _, err := VerifyChainWithRevocation(fixture.anchor, fixture.path,
				evidence, fixture.options); !errors.Is(err, ErrChain) {
				t.Fatalf("removeFromCRL outside hold scope accepted: %v", err)
			}
		})
	}
}
