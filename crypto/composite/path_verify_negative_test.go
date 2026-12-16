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

func assertChainRefused(t *testing.T, fixture testPath) {
	t.Helper()
	if _, err := VerifyChain(fixture.anchor, fixture.path, fixture.crls, fixture.options); !errors.Is(err, ErrChain) {
		t.Fatalf("expected ErrChain, got %v", err)
	}
}

func TestVerifyCompositeSignatureComponentsSeparately(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	fixture := newTestPath(t, MLDSA44Ed25519)
	parts, err := splitSequence(fixture.path[1])
	if err != nil {
		t.Fatal(err)
	}
	signature, err := parseAlignedBits(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	spec, err := MLDSA44Ed25519.spec()
	if err != nil {
		t.Fatal(err)
	}
	for _, index := range []int{0, spec.sigSize} {
		changed := append([]byte(nil), signature...)
		changed[index] ^= 1
		encoded, err := sequence(parts[0].full, parts[1].full, bitString(changed))
		if err != nil {
			t.Fatal(err)
		}
		copyFixture := fixture
		copyFixture.path = [][]byte{fixture.path[0], encoded}
		assertChainRefused(t, copyFixture)
	}
}

func TestVerifyCompositeIssuerConstraints(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	fixture := newTestPath(t, MLDSA44Ed25519)
	rootZeroDER, err := CreateCertificate(&x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "path root"},
		NotBefore:    fixture.options.Time.Add(-time.Hour),
		NotAfter:     fixture.options.Time.Add(24 * time.Hour),
		IsCA:         true, BasicConstraintsValid: true, MaxPathLen: 0, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}, nil, mustPublic(t, fixture.rootKey), fixture.rootKey, fixture.options.DERLimits)
	if err != nil {
		t.Fatal(err)
	}
	noIntermediateAllowed := fixture
	noIntermediateAllowed.anchor = rootZeroDER
	assertChainRefused(t, noIntermediateAllowed)

	for _, usage := range []x509.KeyUsage{x509.KeyUsageCRLSign, x509.KeyUsageCertSign} {
		intermediateDER, err := CreateCertificateFromIssuer(&x509.Certificate{
			SerialNumber: big.NewInt(2),
			Subject:      pkix.Name{CommonName: "path intermediate"},
			NotBefore:    fixture.options.Time.Add(-time.Hour),
			NotAfter:     fixture.options.Time.Add(12 * time.Hour),
			IsCA:         true, BasicConstraintsValid: true,
			KeyUsage: usage,
		}, fixture.root, mustPublic(t, fixture.intermediateKey), fixture.rootKey, fixture.options.DERLimits)
		if err != nil {
			t.Fatal(err)
		}
		changed := fixture
		changed.path = [][]byte{intermediateDER, fixture.path[1]}
		assertChainRefused(t, changed)
	}
}

func TestVerifyCompositeCRLFreshnessAndProfile(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	fixture := newTestPath(t, MLDSA44Ed25519)
	stale, err := CreateRevocationListFromIssuer(&x509.RevocationList{
		Number:     big.NewInt(4),
		ThisUpdate: fixture.options.Time.Add(-2 * time.Hour),
		NextUpdate: fixture.options.Time.Add(-time.Hour),
	}, fixture.root, fixture.rootKey, fixture.options.DERLimits)
	if err != nil {
		t.Fatal(err)
	}
	changed := fixture
	changed.crls = [][]byte{stale, fixture.crls[1]}
	assertChainRefused(t, changed)
	other := newTestPath(t, MLDSA65P256)
	changed = fixture
	changed.anchor = other.anchor
	assertChainRefused(t, changed)
}

func TestVerifyCompositeCRLEntryExtensions(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	fixture := newTestPath(t, MLDSA44Ed25519)
	newList := func(entry x509.RevocationListEntry) []byte {
		t.Helper()
		encoded, err := CreateRevocationListFromIssuer(&x509.RevocationList{
			Number:                    big.NewInt(7),
			ThisUpdate:                fixture.options.Time.Add(-time.Minute),
			NextUpdate:                fixture.options.Time.Add(time.Hour),
			RevokedCertificateEntries: []x509.RevocationListEntry{entry},
		}, fixture.intermediate, fixture.intermediateKey, fixture.options.DERLimits)
		if err != nil {
			t.Fatal(err)
		}
		return encoded
	}
	entry := x509.RevocationListEntry{
		SerialNumber:   big.NewInt(99),
		RevocationTime: fixture.options.Time.Add(-time.Hour),
		ReasonCode:     8,
	}
	withRemoveFromCRL := fixture
	withRemoveFromCRL.crls = [][]byte{fixture.crls[0], newList(entry)}
	assertChainRefused(t, withRemoveFromCRL)

	entry.ReasonCode = 0
	entry.ExtraExtensions = []pkix.Extension{{
		Id:    asn1.ObjectIdentifier{2, 5, 29, 24},
		Value: []byte{0x16, 0x03, 'b', 'a', 'd'},
	}}
	withMalformedInvalidity := fixture
	withMalformedInvalidity.crls = [][]byte{fixture.crls[0], newList(entry)}
	assertChainRefused(t, withMalformedInvalidity)

	duplicate, err := CreateRevocationListFromIssuer(&x509.RevocationList{
		Number:     big.NewInt(8),
		ThisUpdate: fixture.options.Time.Add(-time.Minute),
		NextUpdate: fixture.options.Time.Add(time.Hour),
		RevokedCertificateEntries: []x509.RevocationListEntry{
			{SerialNumber: big.NewInt(99), RevocationTime: fixture.options.Time.Add(-time.Hour)},
			{SerialNumber: big.NewInt(99), RevocationTime: fixture.options.Time.Add(-time.Hour)},
		},
	}, fixture.intermediate, fixture.intermediateKey, fixture.options.DERLimits)
	if err != nil {
		t.Fatal(err)
	}
	withDuplicateSerial := fixture
	withDuplicateSerial.crls = [][]byte{fixture.crls[0], duplicate}
	assertChainRefused(t, withDuplicateSerial)
}

func mustPublic(t *testing.T, key *PrivateKey) *PublicKey {
	t.Helper()
	public, err := key.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	return public
}
