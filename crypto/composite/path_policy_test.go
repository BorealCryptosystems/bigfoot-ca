package composite

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func pathWithPolicies(t *testing.T, fixture testPath, intermediatePolicies, leafPolicies []x509.OID, mappings []x509.PolicyMapping, configure ...func(*x509.Certificate)) testPath {
	t.Helper()
	now := fixture.options.Time
	template := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "path intermediate"},
		NotBefore:    now.Add(-time.Hour), NotAfter: now.Add(12 * time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage:       x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		Policies:       intermediatePolicies,
		PolicyMappings: mappings,
	}
	for _, set := range configure {
		set(template)
	}
	intermediateDER, err := CreateCertificateFromIssuer(template,
		fixture.root, mustPublic(t, fixture.intermediateKey), fixture.rootKey, fixture.options.DERLimits)
	if err != nil {
		t.Fatal(err)
	}
	intermediate, err := ParseCertificate(intermediateDER, fixture.options.DERLimits)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := Generate(intermediate.Profile())
	if err != nil {
		t.Fatal(err)
	}
	leafDER, err := CreateCertificateFromIssuer(&x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "path leaf"},
		NotBefore:    now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		Policies:    leafPolicies,
	}, intermediate, mustPublic(t, leafKey), fixture.intermediateKey, fixture.options.DERLimits)
	if err != nil {
		t.Fatal(err)
	}
	fixture.path = [][]byte{intermediateDER, leafDER}
	fixture.intermediate = intermediate
	return fixture
}

func TestVerifyCompositePolicyMapping(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	a := mustParseOID(t, "1.2.3.4")
	b := mustParseOID(t, "1.2.3.5")
	base := newTestPath(t, MLDSA44Ed25519)
	chain := pathWithPolicies(t, base, []x509.OID{a}, []x509.OID{b}, []x509.PolicyMapping{{
		IssuerDomainPolicy: a, SubjectDomainPolicy: b,
	}})
	chain.options.RequireExplicitPolicy = true
	chain.options.PolicyOIDs = []x509.OID{a}
	if _, err := VerifyChain(chain.anchor, chain.path, chain.crls, chain.options); err != nil {
		t.Fatalf("mapped policy chain refused: %v", err)
	}
	inhibited := chain
	inhibited.options.InhibitPolicyMapping = true
	if _, err := VerifyChain(inhibited.anchor, inhibited.path, inhibited.crls, inhibited.options); !errors.Is(err, ErrChain) {
		t.Fatalf("inhibited mapping accepted: %v", err)
	}
	unmapped := pathWithPolicies(t, base, []x509.OID{a}, []x509.OID{b}, nil)
	unmapped.options.RequireExplicitPolicy = true
	unmapped.options.PolicyOIDs = []x509.OID{a}
	if _, err := VerifyChain(unmapped.anchor, unmapped.path, unmapped.crls, unmapped.options); !errors.Is(err, ErrChain) {
		t.Fatalf("disjoint policies accepted: %v", err)
	}
	unmapped.options.RequireExplicitPolicy = false
	if _, err := VerifyChain(unmapped.anchor, unmapped.path, unmapped.crls, unmapped.options); !errors.Is(err, ErrChain) {
		t.Fatalf("requested policy ignored: %v", err)
	}
	bound := chain
	bound.options.MaxPolicyWork = 1
	if _, err := VerifyChain(bound.anchor, bound.path, bound.crls, bound.options); !errors.Is(err, ErrChain) {
		t.Fatalf("policy work bound ignored: %v", err)
	}
	tooManyRequested := chain
	tooManyRequested.options.MaxPolicyWork = 2
	tooManyRequested.options.PolicyOIDs = []x509.OID{a, b, a}
	if _, err := VerifyChain(tooManyRequested.anchor, tooManyRequested.path, tooManyRequested.crls, tooManyRequested.options); !errors.Is(err, ErrChain) {
		t.Fatalf("requested policy count exceeded work bound: %v", err)
	}
}

func TestVerifyCompositePolicyMappingFromAnyPolicy(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	any := mustParseOID(t, "2.5.29.32.0")
	a := mustParseOID(t, "1.2.3.4")
	b := mustParseOID(t, "1.2.3.5")
	fixture := pathWithPolicies(t, newTestPath(t, MLDSA44Ed25519),
		[]x509.OID{any}, []x509.OID{b}, []x509.PolicyMapping{{
			IssuerDomainPolicy: a, SubjectDomainPolicy: b,
		}})
	fixture.options.PolicyOIDs = []x509.OID{a}
	if _, err := VerifyChain(fixture.anchor, fixture.path, fixture.crls, fixture.options); err != nil {
		t.Fatalf("anyPolicy mapping path refused: %v", err)
	}
	fixture.options.InhibitPolicyMapping = true
	if _, err := VerifyChain(fixture.anchor, fixture.path, fixture.crls, fixture.options); !errors.Is(err, ErrChain) {
		t.Fatalf("inhibited anyPolicy mapping accepted: %v", err)
	}
}

func TestVerifyCompositePolicyConstraintExtensions(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	a := mustParseOID(t, "1.2.3.4")
	b := mustParseOID(t, "1.2.3.5")
	any := mustParseOID(t, "2.5.29.32.0")
	base := newTestPath(t, MLDSA44Ed25519)
	explicit := pathWithPolicies(t, base, nil, nil, nil, func(cert *x509.Certificate) {
		cert.RequireExplicitPolicyZero = true
	})
	assertChainRefused(t, explicit)

	inhibitMapping := pathWithPolicies(t, base, []x509.OID{a}, []x509.OID{b},
		[]x509.PolicyMapping{{IssuerDomainPolicy: a, SubjectDomainPolicy: b}},
		func(cert *x509.Certificate) { cert.InhibitPolicyMappingZero = true })
	inhibitMapping.options.PolicyOIDs = []x509.OID{a}
	if _, err := VerifyChain(inhibitMapping.anchor, inhibitMapping.path, inhibitMapping.crls, inhibitMapping.options); err != nil {
		t.Fatalf("mapping in the inhibiting certificate was refused: %v", err)
	}

	inhibitAny := pathWithPolicies(t, base, []x509.OID{a}, []x509.OID{any}, nil,
		func(cert *x509.Certificate) { cert.InhibitAnyPolicyZero = true })
	inhibitAny.options.PolicyOIDs = []x509.OID{a}
	assertChainRefused(t, inhibitAny)
}

func TestVerifyCompositePolicyMappingInhibitedAtNextIntermediate(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	a := mustParseOID(t, "1.2.3.4")
	b := mustParseOID(t, "1.2.3.5")
	build := func(inhibit bool) testPath {
		t.Helper()
		base := newTestPath(t, MLDSA44Ed25519)
		first := pathWithPolicies(t, base, []x509.OID{a}, nil, nil, func(cert *x509.Certificate) {
			cert.InhibitPolicyMappingZero = inhibit
		})
		now := first.options.Time
		secondKey, err := Generate(MLDSA44Ed25519)
		if err != nil {
			t.Fatal(err)
		}
		secondDER, err := CreateCertificateFromIssuer(&x509.Certificate{
			SerialNumber: big.NewInt(4),
			Subject:      pkix.Name{CommonName: "path intermediate"},
			NotBefore:    now.Add(-time.Hour), NotAfter: now.Add(6 * time.Hour),
			IsCA: true, BasicConstraintsValid: true,
			KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			Policies: []x509.OID{a},
			PolicyMappings: []x509.PolicyMapping{{
				IssuerDomainPolicy: a, SubjectDomainPolicy: b,
			}},
		}, first.intermediate, mustPublic(t, secondKey), first.intermediateKey, first.options.DERLimits)
		if err != nil {
			t.Fatal(err)
		}
		second, err := ParseCertificate(secondDER, first.options.DERLimits)
		if err != nil {
			t.Fatal(err)
		}
		leafKey, err := Generate(MLDSA44Ed25519)
		if err != nil {
			t.Fatal(err)
		}
		leafDER, err := CreateCertificateFromIssuer(&x509.Certificate{
			SerialNumber: big.NewInt(5),
			Subject:      pkix.Name{CommonName: "path leaf"},
			NotBefore:    now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
			KeyUsage:    x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			Policies:    []x509.OID{b},
		}, second, mustPublic(t, leafKey), secondKey, first.options.DERLimits)
		if err != nil {
			t.Fatal(err)
		}
		secondCRL, err := CreateRevocationListFromIssuer(&x509.RevocationList{
			Number: big.NewInt(9), ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour),
		}, second, secondKey, first.options.DERLimits)
		if err != nil {
			t.Fatal(err)
		}
		firstCRL, err := CreateRevocationListFromIssuer(&x509.RevocationList{
			Number: big.NewInt(8), ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour),
		}, first.intermediate, first.intermediateKey, first.options.DERLimits)
		if err != nil {
			t.Fatal(err)
		}
		first.path = [][]byte{first.path[0], secondDER, leafDER}
		first.crls = [][]byte{first.crls[0], firstCRL, secondCRL}
		first.options.MaxCertificates = 4
		first.options.MaxCRLs = 3
		first.options.PolicyOIDs = []x509.OID{a}
		return first
	}
	allowed := build(false)
	if _, err := VerifyChain(allowed.anchor, allowed.path, allowed.crls, allowed.options); err != nil {
		t.Fatalf("unrestricted mapping path refused: %v", err)
	}
	inhibited := build(true)
	assertChainRefused(t, inhibited)
}

func TestPolicyMappingFromAnyPolicyUsesPreviousDepth(t *testing.T) {
	graph, err := newPathPolicyGraph(100)
	if err != nil {
		t.Fatal(err)
	}
	if err := graph.advance([]string{pathAnyPolicy}, true); err != nil {
		t.Fatal(err)
	}
	issuer := "issuer-policy"
	subject := "subject-policy"
	if err := graph.mapPolicies([]pathPolicyMapping{{issuer: issuer, subject: subject}}, true); err != nil {
		t.Fatal(err)
	}
	parent := graph.levels[0][pathAnyPolicy]
	node := graph.levels[1][issuer]
	if node == nil || len(node.parents) != 1 || !node.parents[parent] ||
		len(node.expected) != 1 || node.expected[0] != subject {
		t.Fatal("policy mapping node is not linked to the previous depth")
	}
	if len(node.children) != 0 || !parent.children[node] {
		t.Fatal("policy graph contains a same-depth edge or a missing parent edge")
	}
}

func TestPolicyGraphBoundedCartesianMappings(t *testing.T) {
	const depth = 8
	graph, err := newPathPolicyGraph(10000)
	if err != nil {
		t.Fatal(err)
	}
	mappings := []pathPolicyMapping{
		{issuer: "A", subject: "A"},
		{issuer: "A", subject: "B"},
		{issuer: "B", subject: "A"},
		{issuer: "B", subject: "B"},
	}
	for i := 0; i < depth; i++ {
		if err := graph.advance([]string{"A", "B", pathAnyPolicy}, true); err != nil {
			t.Fatal(err)
		}
		if err := graph.mapPolicies(mappings, true); err != nil {
			t.Fatal(err)
		}
		if len(graph.levels[i+1]) > 3 {
			t.Fatal("policy graph exceeded a linear number of nodes")
		}
		for _, node := range graph.levels[i+1] {
			for parent := range node.parents {
				if graph.levels[i][parent.oid] != parent {
					t.Fatal("policy graph has a nonadjacent parent edge")
				}
			}
		}
	}
	if len(graph.levels) != depth+1 || graph.work > graph.limit {
		t.Fatal("policy graph depth or work bound is inconsistent")
	}
}
