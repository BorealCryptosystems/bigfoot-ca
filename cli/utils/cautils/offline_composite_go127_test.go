//go:build go1.27

package cautils

import (
	"bytes"
	"encoding/pem"
	"os"
	"testing"

	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

func TestCompositeOfflineResponsePreservesChainEntries(t *testing.T) {
	encoded, err := os.ReadFile("../../command/ca/testdata/composite-39-chain.pem")
	if err != nil {
		t.Fatal(err)
	}
	var chain []casapi.X509Certificate
	for len(encoded) > 0 {
		block, rest := pem.Decode(encoded)
		if block == nil {
			t.Fatal("invalid test certificate bundle")
		}
		certificate, err := casapi.ParseCompositeCertificate(block.Bytes,
			composite.MLDSA44Ed25519, composite.DERLimits{
				MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000,
			})
		if err != nil {
			t.Fatal(err)
		}
		chain = append(chain, certificate)
		encoded = bytes.TrimSpace(rest)
	}
	if len(chain) != 2 {
		t.Fatal("test bundle requires two certificates")
	}
	three := append(append([]casapi.X509Certificate(nil), chain...), chain[1])
	response, err := compositeOfflineResponse(three)
	if err != nil || len(response.CertChainPEM) != 3 ||
		!bytes.Equal(response.CertChainPEM[2].Raw, chain[1].RawDER()) {
		t.Fatalf("offline response discarded an issuer entry: %v", err)
	}
	if _, err := compositeOfflineResponse(chain[:1]); err == nil {
		t.Fatal("response without issuer accepted")
	}
	tooMany := make([]casapi.X509Certificate, 33)
	if _, err := compositeOfflineResponse(tooMany); err == nil {
		t.Fatal("unbounded response chain accepted")
	}
}
