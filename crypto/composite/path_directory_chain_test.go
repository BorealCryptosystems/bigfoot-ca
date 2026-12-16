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

func TestVerifyCompositeDirectoryNameConstraint(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	fixture := newTestPath(t, MLDSA44Ed25519)
	base, err := asn1.Marshal(pkix.Name{Organization: []string{"Allowed Org"}}.ToRDNSequence())
	if err != nil {
		t.Fatal(err)
	}
	constraint := wrapDER(0x30, wrapDER(0xa0, wrapDER(0x30, wrapDER(0xa4, base))))
	now := fixture.options.Time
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
	issueLeaf := func(organization string) []byte {
		t.Helper()
		key, err := Generate(MLDSA44Ed25519)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := CreateCertificateFromIssuer(&x509.Certificate{
			SerialNumber: big.NewInt(3),
			Subject:      pkix.Name{Organization: []string{organization}, CommonName: "service"},
			NotBefore:    now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
			KeyUsage:    x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}, intermediate, mustPublic(t, key), fixture.intermediateKey, fixture.options.DERLimits)
		if err != nil {
			t.Fatal(err)
		}
		return leaf
	}
	fixture.path[1] = issueLeaf("allowed org")
	if _, err := VerifyChain(fixture.anchor, fixture.path, fixture.crls, fixture.options); err != nil {
		t.Fatalf("permitted directory name refused: %v", err)
	}
	fixture.path[1] = issueLeaf("other org")
	if _, err := VerifyChain(fixture.anchor, fixture.path, fixture.crls, fixture.options); !errors.Is(err, ErrChain) {
		t.Fatalf("directory name outside subtree accepted: %v", err)
	}
}
