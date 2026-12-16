//go:build go1.27

package ca

import (
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
)

func TestNewMLDSAACMEAccountKey(t *testing.T) {
	for _, algorithm := range []string{jose.MLDSA44, jose.MLDSA65, jose.MLDSA87} {
		t.Run(algorithm, func(t *testing.T) {
			key, err := newACMEAccountKey(algorithm)
			if err != nil {
				t.Fatal(err)
			}
			if !key.Valid() || key.Algorithm != algorithm {
				t.Fatal("generated account key has the wrong algorithm")
			}
			if err := validateACMEAccountPrivateKey(key); err != nil {
				t.Fatalf("valid supplied ML-DSA key was refused: %v", err)
			}
			encoded, err := json.Marshal(key)
			if err != nil {
				t.Fatal(err)
			}
			var fields map[string]string
			if err := json.Unmarshal(encoded, &fields); err != nil {
				t.Fatal(err)
			}
			seed, err := base64.RawURLEncoding.DecodeString(fields["priv"])
			if err != nil || len(seed) != 32 || fields["kty"] != jose.AKP || fields["alg"] != algorithm || fields["pub"] == "" || fields["crv"] != "" {
				t.Fatal("account JWK does not use RFC 9964 AKP fields")
			}
			public := key.Public()
			if !public.Valid() {
				t.Fatal("public account key is invalid")
			}
			if err := validateACMEAccountPrivateKey(&public); err == nil {
				t.Fatal("public ML-DSA key was accepted as an account signing key")
			}
			signer, err := jose.NewSigner(jose.SigningKey{
				Algorithm: jose.SignatureAlgorithm(algorithm),
				Key:       key.Key,
			}, nil)
			if err != nil {
				t.Fatal(err)
			}
			signed, err := signer.Sign([]byte("account-proof"))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := signed.Verify(public.Key); err != nil {
				t.Fatalf("account signature did not verify: %v", err)
			}
		})
	}
}
