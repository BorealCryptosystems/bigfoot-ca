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

func testCRLDistributionPoint(t *testing.T, uri string, reasons []byte, issuer []byte) []byte {
	t.Helper()
	name := wrapDER(0xa0, wrapDER(0xa0, wrapDER(0x86, []byte(uri))))
	fields := [][]byte{name}
	if len(reasons) != 0 {
		fields = append(fields, wrapDER(0x81, reasons))
	}
	if len(issuer) != 0 {
		fields = append(fields, wrapDER(0xa2, wrapDER(0xa4, issuer)))
	}
	point, err := sequence(fields...)
	if err != nil {
		t.Fatal(err)
	}
	return point
}

func testCRLIssuingPoint(t *testing.T, uri string, reasons []byte, indirect bool) []byte {
	t.Helper()
	fields := [][]byte{wrapDER(0xa0, wrapDER(0xa0, wrapDER(0x86, []byte(uri))))}
	if len(reasons) != 0 {
		fields = append(fields, wrapDER(0x83, reasons))
	}
	if indirect {
		fields = append(fields, wrapDER(0x84, []byte{0xff}))
	}
	idp, err := sequence(fields...)
	if err != nil {
		t.Fatal(err)
	}
	return idp
}

func testLeafWithCRLPoints(t *testing.T, fixture testPath, points ...[]byte) []byte {
	return testLeafWithCRLPointsAndPolicies(t, fixture, nil, points...)
}

func testLeafWithCRLPointsAndPolicies(t *testing.T, fixture testPath,
	policies []x509.OID, points ...[]byte,
) []byte {
	t.Helper()
	cdp, err := sequence(points...)
	if err != nil {
		t.Fatal(err)
	}
	key, err := Generate(fixture.intermediate.Profile())
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := CreateCertificateFromIssuer(&x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "path leaf"},
		NotBefore:    fixture.options.Time.Add(-time.Hour),
		NotAfter:     fixture.options.Time.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		Policies:     policies,
		ExtraExtensions: []pkix.Extension{{
			Id: asn1.ObjectIdentifier{2, 5, 29, 31}, Value: cdp,
		}},
	}, fixture.intermediate, mustPublic(t, key), fixture.intermediateKey, fixture.options.DERLimits)
	if err != nil {
		t.Fatal(err)
	}
	return leaf
}

func testScopedCRL(t *testing.T, fixture testPath, number int64, idp []byte,
	revoked bool,
) []byte {
	t.Helper()
	var entries []x509.RevocationListEntry
	if revoked {
		entries = []x509.RevocationListEntry{{
			SerialNumber:   big.NewInt(3),
			RevocationTime: fixture.options.Time.Add(-time.Minute),
			ReasonCode:     9,
		}}
	}
	crl, err := CreateRevocationListFromIssuer(&x509.RevocationList{
		Number:     big.NewInt(number),
		ThisUpdate: fixture.options.Time.Add(-time.Minute),
		NextUpdate: fixture.options.Time.Add(time.Hour),
		ExtraExtensions: []pkix.Extension{{
			Id: asn1.ObjectIdentifier{2, 5, 29, 28}, Critical: true, Value: idp,
		}},
		RevokedCertificateEntries: entries,
	}, fixture.intermediate, fixture.intermediateKey, fixture.options.DERLimits)
	if err != nil {
		t.Fatal(err)
	}
	return crl
}

func TestVerifyChainWithPartialReasons(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	const uriOne = "https://ca.example.test/reasons-1-6"
	const uriTwo = "https://ca.example.test/reasons-7-8"
	const uriFull = "https://ca.example.test/all-reasons"
	first := []byte{1, 0x7e}
	second := []byte{7, 0x01, 0x80}
	for _, profile := range []Profile{MLDSA44Ed25519, MLDSA65P256, MLDSA87P384} {
		t.Run(profileName(profile), func(t *testing.T) {
			fixture := newTestPath(t, profile)
			fixture.path[1] = testLeafWithCRLPoints(t, fixture,
				testCRLDistributionPoint(t, uriFull, nil, nil),
				testCRLDistributionPoint(t, uriOne, first, nil),
				testCRLDistributionPoint(t, uriTwo, second, nil))
			// The issuer also publishes a complete CRL, as RFC 5280 requires.
			// The caller deliberately supplies only the two partial CRLs to
			// exercise reason-union validation without a full CRL in its cache.
			crlFull := testScopedCRL(t, fixture, 10,
				testCRLIssuingPoint(t, uriFull, nil, false), false)
			crlOne := testScopedCRL(t, fixture, 11, testCRLIssuingPoint(t, uriOne, first, false), false)
			crlTwo := testScopedCRL(t, fixture, 12, testCRLIssuingPoint(t, uriTwo, second, false), false)
			fixture.options.MaxCRLs = 3
			evidence := directTestEvidence(fixture.crls)
			evidence[1] = RevocationSet{Proofs: []RevocationProof{
				DirectCRLProof{CompleteDER: crlOne},
				DirectCRLProof{CompleteDER: crlTwo},
			}}
			if _, err := VerifyChainWithRevocation(fixture.anchor, fixture.path,
				evidence, fixture.options); err != nil {
				t.Fatalf("full union rejected: %v", err)
			}
			exportExtendedInterop(t, profile, "partial", map[string][]byte{
				"root.der": fixture.anchor, "intermediate.der": fixture.path[0],
				"leaf.der": fixture.path[1], "root.crl": fixture.crls[0],
				"first.crl": crlOne, "second.crl": crlTwo,
				"full.crl": crlFull,
			})
			lowNameBudget := fixture.options
			lowNameBudget.MaxNameWork = 1
			if _, err := VerifyChainWithRevocation(fixture.anchor, fixture.path,
				evidence, lowNameBudget); !errors.Is(err, ErrChain) {
				t.Fatalf("exhausted CRL name budget accepted: %v", err)
			}
			if _, err := VerifyChain(fixture.anchor, fixture.path, fixture.crls, fixture.options); !errors.Is(err, ErrChain) {
				t.Fatalf("legacy direct verifier accepted partitioned DP: %v", err)
			}
			evidence[1].Proofs = evidence[1].Proofs[:1]
			if _, err := VerifyChainWithRevocation(fixture.anchor, fixture.path,
				evidence, fixture.options); !errors.Is(err, ErrChain) {
				t.Fatalf("incomplete reason coverage accepted: %v", err)
			}
			evidence[1].Proofs = append(evidence[1].Proofs,
				DirectCRLProof{CompleteDER: testScopedCRL(t, fixture, 13,
					testCRLIssuingPoint(t, uriTwo, second, false), true)})
			if _, err := VerifyChainWithRevocation(fixture.anchor, fixture.path,
				evidence, fixture.options); !errors.Is(err, ErrChain) {
				t.Fatalf("revocation in second partition accepted: %v", err)
			}
		})
	}
}
