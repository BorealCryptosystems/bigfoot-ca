// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"bytes"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

// Capture a real activation response and exercise the verifier with a
// stale, incomplete, or altered response. No key leaves the real signer.
type activationResponse struct {
	*composite.PrivateKey
	previous []byte
	mode     string
}

func (r *activationResponse) Sign(message, context []byte) ([]byte, error) {
	if r.mode == "replay" {
		return bytes.Clone(r.previous), nil
	}
	sig, err := r.PrivateKey.Sign(message, context)
	if err != nil {
		return nil, err
	}
	switch r.mode {
	case "incomplete":
		sig = sig[:len(sig)/2]
	case "first":
		sig[0] ^= 1
	case "last":
		sig[len(sig)-1] ^= 1
	default:
		r.previous = bytes.Clone(sig)
	}
	return sig, nil
}

func testIssuerActivationProof(t *testing.T, issuer *composite.Certificate, key *composite.PrivateKey) {
	t.Helper()
	response := &activationResponse{PrivateKey: key}
	if err := apiv1.ProveCompositeIssuer(issuer, response); err != nil {
		t.Fatal(err)
	}
	response.mode = "replay"
	if err := apiv1.ProveCompositeCRLIssuer(issuer, response); err == nil {
		t.Fatal("accepted a stale issuing proof for CRL signing")
	}
	response.mode = ""
	if err := apiv1.ProveCompositeCRLIssuer(issuer, response); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"replay", "incomplete", "first", "last"} {
		response.mode = mode
		if err := apiv1.ProveCompositeIssuer(issuer, response); err == nil {
			t.Fatalf("accepted %s activation response", mode)
		}
	}
}

func TestIssuerProofTimeout(t *testing.T) {
	for _, raw := range []string{"", "pkcs11:token=ca", "pkcs11:sign-timeout=0s", "pkcs11:sign-timeout=-1s", "pkcs11:sign-timeout=x"} {
		if _, err := issuerProofTimeout(raw); err == nil {
			t.Fatal("accepted an absent or invalid activation timeout")
		}
	}
	if got, err := issuerProofTimeout("pkcs11:token=ca;sign-timeout=30s"); err != nil || got != 30*time.Second {
		t.Fatalf("wrong activation timeout: %v %v", got, err)
	}
}
