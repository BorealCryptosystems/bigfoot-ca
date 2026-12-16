//go:build go1.27

package pemutil_test

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"strconv"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/keyutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

func TestMLDSAPKCS8RejectsInvalidSeedLengths(t *testing.T) {
	for _, name := range []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"} {
		t.Run(name, func(t *testing.T) {
			key, err := keyutil.GenerateKey("AKP", name, 0)
			if err != nil {
				t.Fatal(err)
			}
			signer, ok := key.(*mldsa.PrivateKey)
			if !ok {
				t.Fatalf("wrong key type: %T", key)
			}
			pkcs8, err := x509.MarshalPKCS8PrivateKey(signer)
			if err != nil {
				t.Fatal(err)
			}
			var privateInfo struct {
				Version    int
				Algorithm  pkix.AlgorithmIdentifier
				PrivateKey []byte
			}
			if _, err := asn1.Unmarshal(pkcs8, &privateInfo); err != nil {
				t.Fatal(err)
			}
			if len(privateInfo.PrivateKey) != 34 || privateInfo.PrivateKey[0] != 0x80 || privateInfo.PrivateKey[1] != 32 {
				t.Fatal("unexpected seed encoding")
			}
			seed := privateInfo.PrivateKey[2:]
			for _, size := range []int{31, 33} {
				t.Run(strconv.Itoa(size)+"-byte-seed", func(t *testing.T) {
					changedSeed := make([]byte, size)
					copy(changedSeed, seed)
					if size > len(seed) {
						if _, err := rand.Read(changedSeed[len(seed):]); err != nil {
							t.Fatal(err)
						}
					}
					privateInfo.PrivateKey = append([]byte{0x80, byte(size)}, changedSeed...)
					malformed, err := asn1.Marshal(privateInfo)
					if err != nil {
						t.Fatal(err)
					}
					if _, err := x509.ParsePKCS8PrivateKey(malformed); err == nil {
						t.Fatal("PKCS#8 accepted an invalid ML-DSA seed length")
					}
					plain := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: malformed})
					if _, err := pemutil.Parse(plain); err == nil {
						t.Fatal("PEM accepted an invalid ML-DSA seed length")
					}
					password := make([]byte, 32)
					if _, err := rand.Read(password); err != nil {
						t.Fatal(err)
					}
					block, err := pemutil.EncryptPKCS8PrivateKey(rand.Reader, malformed, password, pemutil.DefaultEncCipher)
					if err != nil {
						t.Fatal(err)
					}
					if _, err := pemutil.Parse(pem.EncodeToMemory(block), pemutil.WithPassword(password)); err == nil {
						t.Fatal("encrypted PEM accepted an invalid ML-DSA seed length")
					}
				})
			}
		})
	}
}
