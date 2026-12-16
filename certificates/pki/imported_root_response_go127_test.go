//go:build go1.27

package pki

import (
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
)

func TestImportedMLDSARootResponseIncludesPublicKey(t *testing.T) {
	for _, profile := range []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"} {
		t.Run(profile, func(t *testing.T) {
			p, err := New(apiv1.Options{Type: apiv1.SoftCAS, IsCreator: true}, WithHelm(), WithX509Profile(profile))
			if err != nil {
				t.Fatal(err)
			}
			root, err := p.GenerateRootCertificate("test", "test", "test", nil)
			if err != nil {
				t.Fatal(err)
			}
			imported := p.CreateCertificateAuthorityResponse(root.Certificate, root.PrivateKey)
			if err := validateMLDSACAResponse(profile, imported, nil); err != nil {
				t.Fatalf("valid imported root refused: %v", err)
			}
			other, err := p.GenerateRootCertificate("other", "other", "other", nil)
			if err != nil {
				t.Fatal(err)
			}
			wrong := p.CreateCertificateAuthorityResponse(root.Certificate, other.PrivateKey)
			if err := validateMLDSACAResponse(profile, wrong, nil); err == nil {
				t.Fatal("imported root with another private key accepted")
			}
			if got := p.CreateCertificateAuthorityResponse(nil, nil); got.PublicKey != nil {
				t.Fatal("nil certificate acquired a public key")
			}
		})
	}
}
