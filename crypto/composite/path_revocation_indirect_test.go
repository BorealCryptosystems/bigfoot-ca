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

func testIndirectSigner(t *testing.T, fixture testPath) ([]byte, *Certificate, *PrivateKey) {
	t.Helper()
	key, err := Generate(fixture.root.Profile())
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(4),
		Subject:      pkix.Name{CommonName: "delegated CRL signer"},
		SubjectKeyId: []byte{
			4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
			4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
		},
		NotBefore: fixture.options.Time.Add(-time.Hour),
		NotAfter:  fixture.options.Time.Add(time.Hour),
		KeyUsage:  x509.KeyUsageCRLSign,
	}
	preliminaryDER, err := CreateCertificateFromIssuer(template,
		fixture.root, mustPublic(t, key), fixture.rootKey, fixture.options.DERLimits)
	if err != nil {
		t.Fatal(err)
	}
	preliminary, err := ParseCertificate(preliminaryDER, fixture.options.DERLimits)
	if err != nil {
		t.Fatal(err)
	}
	const indirectURI = "https://ca.example.test/indirect.crl"
	points, err := sequence(
		testCRLDistributionPoint(t, "https://ca.example.test/root.crl", nil, nil),
		testCRLDistributionPoint(t, indirectURI, nil, preliminary.SubjectDER()),
	)
	if err != nil {
		t.Fatal(err)
	}
	template.ExtraExtensions = []pkix.Extension{{
		Id: asn1.ObjectIdentifier{2, 5, 29, 31}, Value: points,
	}}
	certificateDER, err := CreateCertificateFromIssuer(template,
		fixture.root, mustPublic(t, key), fixture.rootKey, fixture.options.DERLimits)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := ParseCertificate(certificateDER, fixture.options.DERLimits)
	if err != nil {
		t.Fatal(err)
	}
	return certificateDER, certificate, key
}

func testIndirectCRL(t *testing.T, fixture testPath, signer *Certificate,
	key *PrivateKey, issuer []byte,
) []byte {
	t.Helper()
	const uri = "https://ca.example.test/indirect.crl"
	var entries []x509.RevocationListEntry
	if len(issuer) != 0 {
		entryIssuer := wrapDER(0x30, wrapDER(0xa4, issuer))
		entries = []x509.RevocationListEntry{{
			SerialNumber:   big.NewInt(3),
			RevocationTime: fixture.options.Time.Add(-time.Minute),
			ReasonCode:     1,
			ExtraExtensions: []pkix.Extension{{
				Id: asn1.ObjectIdentifier{2, 5, 29, 29}, Critical: true, Value: entryIssuer,
			}},
		}}
	}
	encoded, err := CreateRevocationListFromIssuer(&x509.RevocationList{
		Number:     big.NewInt(17),
		ThisUpdate: fixture.options.Time.Add(-time.Minute),
		NextUpdate: fixture.options.Time.Add(time.Hour),
		ExtraExtensions: []pkix.Extension{{
			Id: asn1.ObjectIdentifier{2, 5, 29, 28}, Critical: true,
			Value: testCRLIssuingPoint(t, uri, nil, true),
		}},
		RevokedCertificateEntries: entries,
	}, signer, key, fixture.options.DERLimits)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func TestVerifyChainWithIndirectSigner(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	const uri = "https://ca.example.test/indirect.crl"
	for _, profile := range []Profile{MLDSA44Ed25519, MLDSA65P256, MLDSA87P384} {
		t.Run(profileName(profile), func(t *testing.T) {
			fixture := newTestPath(t, profile)
			signerDER, signer, key := testIndirectSigner(t, fixture)
			fixture.path[1] = testLeafWithCRLPoints(t, fixture,
				testCRLDistributionPoint(t, uri, nil, signer.SubjectDER()))
			fixture.options.MaxCertificates = 5
			fixture.options.MaxCRLs = 3
			makeEvidence := func(crl []byte) []RevocationSet {
				result := directTestEvidence(fixture.crls)
				result[1] = RevocationSet{Proofs: []RevocationProof{
					IndirectCRLProof{
						CompleteDER: crl,
						Signer: CRLSignerPath{
							Certificates: [][]byte{signerDER},
							Revocation:   directTestEvidence(fixture.crls[:1]),
						},
					},
				}}
				return result
			}
			clear := makeEvidence(testIndirectCRL(t, fixture, signer, key, nil))
			if _, err := VerifyChainWithRevocation(fixture.anchor, fixture.path,
				clear, fixture.options); err != nil {
				t.Fatalf("valid indirect proof rejected: %v", err)
			}
			policyOID, err := x509.OIDFromInts([]uint64{1, 3, 6, 1, 4, 1, 55555, 1})
			if err != nil {
				t.Fatal(err)
			}
			signerOptions := fixture.options
			signerOptions.PolicyOIDs = []x509.OID{policyOID}
			signerOptions.RequireExplicitPolicy = true
			budget := &revocationBudget{
				certificates: 5,
				crls:         3,
				nameWork:     signerOptions.MaxNameWork,
				active:       make(map[[32]byte]bool),
			}
			if _, err := verifyRevocationPath(fixture.anchor, [][]byte{signerDER},
				directTestEvidence(fixture.crls[:1]), signerOptions,
				pathCRLSigner, budget); err != nil {
				t.Fatalf("CRL signer path inherited target policy: %v", err)
			}
			pointerProof := makeEvidence(clear[1].Proofs[0].(IndirectCRLProof).CompleteDER)
			indirectPointer := pointerProof[1].Proofs[0].(IndirectCRLProof)
			pointerProof[1].Proofs[0] = &indirectPointer
			if _, err := VerifyChainWithRevocation(fixture.anchor, fixture.path,
				pointerProof, fixture.options); err != nil {
				t.Fatalf("pointer indirect proof rejected: %v", err)
			}
			pointerProof[1].Proofs[0] = (*IndirectCRLProof)(nil)
			if _, err := VerifyChainWithRevocation(fixture.anchor, fixture.path,
				pointerProof, fixture.options); !errors.Is(err, ErrChain) {
				t.Fatalf("nil indirect proof accepted: %v", err)
			}
			cycle := makeEvidence(clear[1].Proofs[0].(IndirectCRLProof).CompleteDER)
			cycleProof := cycle[1].Proofs[0].(IndirectCRLProof)
			cycleProof.Signer.Revocation = []RevocationSet{{Proofs: []RevocationProof{
				IndirectCRLProof{
					CompleteDER: cycleProof.CompleteDER,
					Signer: CRLSignerPath{
						Certificates: [][]byte{signerDER},
						Revocation:   directTestEvidence(fixture.crls[:1]),
					},
				},
			}}}
			cycle[1].Proofs[0] = cycleProof
			cycleOptions := fixture.options
			cycleOptions.MaxCertificates = 8
			cycleOptions.MaxCRLs = 5
			if _, err := VerifyChainWithRevocation(fixture.anchor, fixture.path,
				cycle, cycleOptions); !errors.Is(err, ErrChain) {
				t.Fatalf("cyclic signer proof accepted: %v", err)
			}
			cycleBudget := &revocationBudget{
				certificates: cycleOptions.MaxCertificates,
				crls:         cycleOptions.MaxCRLs,
				nameWork:     cycleOptions.MaxNameWork,
				active:       make(map[[32]byte]bool),
			}
			if _, err := verifyRevocationPath(fixture.anchor, fixture.path,
				cycle, cycleOptions, pathEndEntity, cycleBudget); !errors.Is(err, ErrChain) ||
				cycleBudget.crls != 2 {
				t.Fatalf("cycle not stopped before repeated CRL processing: %v, remaining %d",
					err, cycleBudget.crls)
			}
			issuerExtension := pkix.Extension{
				Id: asn1.ObjectIdentifier{2, 5, 29, 29}, Critical: true,
				Value: wrapDER(0x30, wrapDER(0xa4, fixture.intermediate.SubjectDER())),
			}
			makeIndirectUpdate := func(number int64, reason int, delta bool) []byte {
				t.Helper()
				extensions := []pkix.Extension{{
					Id: asn1.ObjectIdentifier{2, 5, 29, 28}, Critical: true,
					Value: testCRLIssuingPoint(t, uri, nil, true),
				}}
				if delta {
					indicator, err := asn1.Marshal(big.NewInt(19))
					if err != nil {
						t.Fatal(err)
					}
					extensions = append(extensions, pkix.Extension{
						Id: asn1.ObjectIdentifier{2, 5, 29, 27}, Critical: true, Value: indicator,
					})
				}
				encoded, err := CreateRevocationListFromIssuer(&x509.RevocationList{
					Number:          big.NewInt(number),
					ThisUpdate:      fixture.options.Time.Add(-time.Minute),
					NextUpdate:      fixture.options.Time.Add(time.Hour),
					ExtraExtensions: extensions,
					RevokedCertificateEntries: []x509.RevocationListEntry{{
						SerialNumber: big.NewInt(3), RevocationTime: fixture.options.Time.Add(-time.Minute),
						ReasonCode: reason, ExtraExtensions: []pkix.Extension{issuerExtension},
					}},
				}, signer, key, fixture.options.DERLimits)
				if err != nil {
					t.Fatal(err)
				}
				return encoded
			}
			baseHold := makeIndirectUpdate(19, 6, false)
			deltaRelease := makeIndirectUpdate(20, 8, true)
			withDelta := makeEvidence(baseHold)
			indirectDelta := withDelta[1].Proofs[0].(IndirectCRLProof)
			indirectDelta.DeltaDER = deltaRelease
			withDelta[1].Proofs[0] = indirectDelta
			withDeltaOptions := fixture.options
			withDeltaOptions.MaxCRLs = 4
			if _, err := VerifyChainWithRevocation(fixture.anchor, fixture.path,
				withDelta, withDeltaOptions); err != nil {
				t.Fatalf("indirect delta release rejected: %v", err)
			}
			if _, err := VerifyChainWithRevocation(fixture.anchor, fixture.path,
				withDelta, fixture.options); !errors.Is(err, ErrChain) {
				t.Fatalf("indirect delta exceeded CRL budget without refusal: %v", err)
			}
			otherIssuer := makeEvidence(testIndirectCRL(t, fixture, signer, key, fixture.root.SubjectDER()))
			if _, err := VerifyChainWithRevocation(fixture.anchor, fixture.path,
				otherIssuer, fixture.options); err != nil {
				t.Fatalf("same serial of different issuer rejected: %v", err)
			}
			revoked := makeEvidence(testIndirectCRL(t, fixture, signer, key, fixture.intermediate.SubjectDER()))
			if _, err := VerifyChainWithRevocation(fixture.anchor, fixture.path,
				revoked, fixture.options); !errors.Is(err, ErrChain) {
				t.Fatalf("indirectly revoked leaf accepted: %v", err)
			}
			leafCertificate, err := ParseCertificate(fixture.path[1], fixture.options.DERLimits)
			if err != nil {
				t.Fatal(err)
			}
			leafView, err := readPathCertificate(leafCertificate, fixture.options.DERLimits)
			if err != nil {
				t.Fatal(err)
			}
			for _, encoding := range []struct {
				name string
				tag  byte
			}{
				{name: "printable to UTF8", tag: 0x0c},
				{name: "printable to Teletex", tag: 0x14},
			} {
				t.Run(encoding.name, func(t *testing.T) {
					issuer := bytes.Clone(fixture.intermediate.SubjectDER())
					valueOffset := bytes.Index(issuer, []byte("path intermediate"))
					if valueOffset < 2 || issuer[valueOffset-2] != 0x13 {
						t.Fatal("unexpected issuer fixture encoding")
					}
					issuer[valueOffset-2] = encoding.tag
					evidence := makeEvidence(testIndirectCRL(t, fixture, signer, key, issuer))
					proof := evidence[1].Proofs[0].(IndirectCRLProof)
					view, err := readPathCRL(proof.CompleteDER, fixture.options)
					if err != nil {
						t.Fatalf("signed CRL fixture rejected before issuer match: %v", err)
					}
					if _, found := view.hasEntry(leafView.issuer, leafView.serial); found ||
						!view.ambiguousEntryIssuer(leafView.issuer, leafView.serial) {
						t.Fatal("reencoded issuer not treated as ambiguous")
					}
					if _, err := VerifyChainWithRevocation(fixture.anchor, fixture.path,
						evidence, fixture.options); !errors.Is(err, ErrChain) {
						t.Fatalf("reencoded revoked issuer accepted: %v", err)
					}
				})
			}
			exportExtendedInterop(t, profile, "indirect", map[string][]byte{
				"root.der": fixture.anchor, "intermediate.der": fixture.path[0],
				"leaf.der": fixture.path[1], "signer.der": signerDER,
				"root.crl":    fixture.crls[0],
				"clear.crl":   clear[1].Proofs[0].(IndirectCRLProof).CompleteDER,
				"revoked.crl": revoked[1].Proofs[0].(IndirectCRLProof).CompleteDER,
			})
			missingSignerProof := makeEvidence(testIndirectCRL(t, fixture, signer, key, nil))
			indirect := missingSignerProof[1].Proofs[0].(IndirectCRLProof)
			indirect.Signer.Revocation = nil
			missingSignerProof[1].Proofs[0] = indirect
			if _, err := VerifyChainWithRevocation(fixture.anchor, fixture.path,
				missingSignerProof, fixture.options); !errors.Is(err, ErrChain) {
				t.Fatalf("unrevoked signer without proof accepted: %v", err)
			}
			wrongIssuerPoint := fixture.path[1]
			fixture.path[1] = testLeafWithCRLPoints(t, fixture,
				testCRLDistributionPoint(t, uri, nil, fixture.root.SubjectDER()))
			if _, err := VerifyChainWithRevocation(fixture.anchor, fixture.path,
				clear, fixture.options); !errors.Is(err, ErrChain) {
				t.Fatalf("wrong cRLIssuer accepted: %v", err)
			}
			fixture.path[1] = wrongIssuerPoint
			revokedSignerCRL, err := CreateRevocationListFromIssuer(&x509.RevocationList{
				Number:     big.NewInt(18),
				ThisUpdate: fixture.options.Time.Add(-time.Minute),
				NextUpdate: fixture.options.Time.Add(time.Hour),
				RevokedCertificateEntries: []x509.RevocationListEntry{{
					SerialNumber: big.NewInt(4), RevocationTime: fixture.options.Time.Add(-time.Minute),
				}},
			}, fixture.root, fixture.rootKey, fixture.options.DERLimits)
			if err != nil {
				t.Fatal(err)
			}
			revokedSigner := makeEvidence(testIndirectCRL(t, fixture, signer, key, nil))
			indirect = revokedSigner[1].Proofs[0].(IndirectCRLProof)
			indirect.Signer.Revocation = directTestEvidence([][]byte{revokedSignerCRL})
			revokedSigner[1].Proofs[0] = indirect
			if _, err := VerifyChainWithRevocation(fixture.anchor, fixture.path,
				revokedSigner, fixture.options); !errors.Is(err, ErrChain) {
				t.Fatalf("revoked CRL signer accepted: %v", err)
			}
			tooFewCertificates := fixture.options
			tooFewCertificates.MaxCertificates = 4
			if _, err := VerifyChainWithRevocation(fixture.anchor, fixture.path,
				clear, tooFewCertificates); !errors.Is(err, ErrChain) {
				t.Fatalf("certificate budget exceeded without refusal: %v", err)
			}
		})
	}
}

func TestIndirectEntryAgainstNoncomparableCertificateIssuer(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	const uri = "https://ca.example.test/indirect.crl"
	for _, profile := range []Profile{MLDSA44Ed25519, MLDSA65P256, MLDSA87P384} {
		t.Run(profileName(profile), func(t *testing.T) {
			fixture := newTestPath(t, profile)
			printable := fixture.intermediate.SubjectDER()
			teletex := bytes.Clone(printable)
			offset := bytes.Index(teletex, []byte("path intermediate"))
			if offset < 2 || teletex[offset-2] != 0x13 {
				t.Fatal("unexpected issuer fixture encoding")
			}
			teletex[offset-2] = 0x14
			intermediateDER, err := CreateCertificateFromIssuer(&x509.Certificate{
				SerialNumber: big.NewInt(2),
				RawSubject:   teletex,
				NotBefore:    fixture.options.Time.Add(-time.Hour),
				NotAfter:     fixture.options.Time.Add(12 * time.Hour),
				IsCA:         true, BasicConstraintsValid: true,
				MaxPathLen: 0, MaxPathLenZero: true,
				KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			}, fixture.root, mustPublic(t, fixture.intermediateKey),
				fixture.rootKey, fixture.options.DERLimits)
			if err != nil {
				t.Fatal(err)
			}
			fixture.intermediate, err = ParseCertificate(intermediateDER, fixture.options.DERLimits)
			if err != nil {
				t.Fatal(err)
			}
			fixture.path[0] = intermediateDER
			signerDER, signer, signerKey := testIndirectSigner(t, fixture)
			fixture.path[1] = testLeafWithCRLPoints(t, fixture,
				testCRLDistributionPoint(t, uri, nil, signer.SubjectDER()))
			utf8Issuer := bytes.Clone(teletex)
			utf8Issuer[offset-2] = 0x0c
			proof := IndirectCRLProof{
				CompleteDER: testIndirectCRL(t, fixture, signer, signerKey, utf8Issuer),
				Signer: CRLSignerPath{
					Certificates: [][]byte{signerDER},
					Revocation:   directTestEvidence(fixture.crls[:1]),
				},
			}
			leaf, err := ParseCertificate(fixture.path[1], fixture.options.DERLimits)
			if err != nil {
				t.Fatal(err)
			}
			leafView, err := readPathCertificate(leaf, fixture.options.DERLimits)
			if err != nil {
				t.Fatal(err)
			}
			crlView, err := readPathCRL(proof.CompleteDER, fixture.options)
			if err != nil || !crlView.ambiguousEntryIssuer(leafView.issuer, leafView.serial) {
				t.Fatal("noncomparable certificate issuer not detected")
			}
			fixture.options.MaxCertificates = 5
			fixture.options.MaxCRLs = 3
			evidence := directTestEvidence(fixture.crls)
			clearProof := proof
			clearProof.CompleteDER = testIndirectCRL(t, fixture, signer, signerKey, nil)
			evidence[1] = RevocationSet{Proofs: []RevocationProof{clearProof}}
			if _, err := VerifyChainWithRevocation(fixture.anchor, fixture.path,
				evidence, fixture.options); err != nil {
				t.Fatalf("clear Teletex issuer chain rejected: %v", err)
			}
			evidence[1] = RevocationSet{Proofs: []RevocationProof{proof}}
			if _, err := VerifyChainWithRevocation(fixture.anchor, fixture.path,
				evidence, fixture.options); !errors.Is(err, ErrChain) {
				t.Fatalf("ambiguous issuer accepted: %v", err)
			}
		})
	}
}

func TestIndirectSignerBranchIgnoresTargetPolicyAndPurpose(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	const uri = "https://ca.example.test/indirect.crl"
	policy := mustParseOID(t, "1.3.6.1.4.1.55555.1")
	for _, profile := range []Profile{MLDSA44Ed25519, MLDSA65P256, MLDSA87P384} {
		t.Run(profileName(profile), func(t *testing.T) {
			fixture := newTestPath(t, profile)
			fixture = pathWithPolicies(t, fixture, []x509.OID{policy}, []x509.OID{policy}, nil)
			branchKey, err := Generate(profile)
			if err != nil {
				t.Fatal(err)
			}
			branchDER, err := CreateCertificateFromIssuer(&x509.Certificate{
				SerialNumber: big.NewInt(5),
				Subject:      pkix.Name{CommonName: "CRL signer branch"},
				NotBefore:    fixture.options.Time.Add(-time.Hour),
				NotAfter:     fixture.options.Time.Add(time.Hour),
				IsCA:         true, BasicConstraintsValid: true,
				MaxPathLen: 0, MaxPathLenZero: true,
				KeyUsage:    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
				ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			}, fixture.root, mustPublic(t, branchKey), fixture.rootKey,
				fixture.options.DERLimits)
			if err != nil {
				t.Fatal(err)
			}
			branch, err := ParseCertificate(branchDER, fixture.options.DERLimits)
			if err != nil {
				t.Fatal(err)
			}
			branchView, err := readPathCertificate(branch, fixture.options.DERLimits)
			if err != nil {
				t.Fatal(err)
			}
			serverOID, ok := extendedUsageOID(x509.ExtKeyUsageServerAuth)
			if !ok || branchView.allowsPurpose(serverOID) {
				t.Fatal("signer branch does not exclude target purpose")
			}
			signerKey, err := Generate(profile)
			if err != nil {
				t.Fatal(err)
			}
			signerDER, err := CreateCertificateFromIssuer(&x509.Certificate{
				SerialNumber: big.NewInt(4),
				Subject:      pkix.Name{CommonName: "branch CRL signer"},
				SubjectKeyId: bytes.Repeat([]byte{4}, 20),
				NotBefore:    fixture.options.Time.Add(-time.Hour),
				NotAfter:     fixture.options.Time.Add(time.Hour),
				KeyUsage:     x509.KeyUsageCRLSign,
			}, branch, mustPublic(t, signerKey), branchKey, fixture.options.DERLimits)
			if err != nil {
				t.Fatal(err)
			}
			signer, err := ParseCertificate(signerDER, fixture.options.DERLimits)
			if err != nil {
				t.Fatal(err)
			}
			fixture.path[1] = testLeafWithCRLPointsAndPolicies(t, fixture,
				[]x509.OID{policy}, testCRLDistributionPoint(t, uri, nil, signer.SubjectDER()))
			branchCRL, err := CreateRevocationListFromIssuer(&x509.RevocationList{
				Number:     big.NewInt(20),
				ThisUpdate: fixture.options.Time.Add(-time.Minute),
				NextUpdate: fixture.options.Time.Add(time.Hour),
			}, fixture.root, fixture.rootKey, fixture.options.DERLimits)
			if err != nil {
				t.Fatal(err)
			}
			signerCRL, err := CreateRevocationListFromIssuer(&x509.RevocationList{
				Number:     big.NewInt(21),
				ThisUpdate: fixture.options.Time.Add(-time.Minute),
				NextUpdate: fixture.options.Time.Add(time.Hour),
			}, branch, branchKey, fixture.options.DERLimits)
			if err != nil {
				t.Fatal(err)
			}
			proof := IndirectCRLProof{
				CompleteDER: testIndirectCRL(t, fixture, signer, signerKey, nil),
				Signer: CRLSignerPath{
					Certificates: [][]byte{branchDER, signerDER},
					Revocation: []RevocationSet{
						{Proofs: []RevocationProof{DirectCRLProof{CompleteDER: branchCRL}}},
						{Proofs: []RevocationProof{DirectCRLProof{CompleteDER: signerCRL}}},
					},
				},
			}
			evidence := directTestEvidence(fixture.crls)
			evidence[1] = RevocationSet{Proofs: []RevocationProof{proof}}
			fixture.options.PolicyOIDs = []x509.OID{policy}
			fixture.options.RequireExplicitPolicy = true
			fixture.options.MaxCertificates = 6
			fixture.options.MaxCRLs = 4
			if _, err := VerifyChainWithRevocation(fixture.anchor, fixture.path,
				evidence, fixture.options); err != nil {
				t.Fatalf("indirect signer inherited target policy or purpose: %v", err)
			}
			withPolicy := fixture.path[1]
			fixture.path[1] = testLeafWithCRLPoints(t, fixture,
				testCRLDistributionPoint(t, uri, nil, signer.SubjectDER()))
			if _, err := VerifyChainWithRevocation(fixture.anchor, fixture.path,
				evidence, fixture.options); !errors.Is(err, ErrChain) {
				t.Fatalf("target without required policy accepted: %v", err)
			}
			fixture.path[1] = withPolicy
		})
	}
}
