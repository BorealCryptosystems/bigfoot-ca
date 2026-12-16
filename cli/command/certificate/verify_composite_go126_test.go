//go:build !go1.27

package certificate

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

func TestVerifyCompositeUnavailableGo126(t *testing.T) {
	oid, err := composite.MLDSA44Ed25519.OID()
	if err != nil {
		t.Fatal(err)
	}
	spki, err := asn1.Marshal(struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}{
		Algorithm: pkix.AlgorithmIdentifier{Algorithm: oid},
		PublicKey: asn1.BitString{Bytes: []byte{1}, BitLength: 8},
	})
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{RawSubjectPublicKeyInfo: spki}
	if handled, err := verifyCompositeIfSelected(nil, cert, nil); !handled || err == nil ||
		!strings.Contains(err.Error(), "Go 1.27") {
		t.Fatalf("composite Go 1.26 refusal = %v, %v", handled, err)
	}
}
