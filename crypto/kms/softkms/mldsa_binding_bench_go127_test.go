//go:build go1.27

package softkms_test

import (
	"context"
	"crypto"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/softkms"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

func BenchmarkMLDSAKMSBinding(b *testing.B) {
	manager, err := softkms.New(context.Background(), apiv1.Options{})
	if err != nil {
		b.Fatal(err)
	}
	defer manager.Close()
	for _, tc := range mldsaKMSCases() {
		b.Run(tc.name, func(b *testing.B) {
			generated, err := manager.CreateKey(&apiv1.CreateKeyRequest{SignatureAlgorithm: tc.algorithm})
			if err != nil {
				b.Fatal(err)
			}
			path := filepath.Join(b.TempDir(), fmt.Sprintf("key-%s.pem", tc.name))
			if _, err := pemutil.Serialize(generated.PrivateKey,
				pemutil.WithPKCS8(true), pemutil.ToFile(path, 0o600)); err != nil {
				b.Fatal(err)
			}
			request := &apiv1.CreateSignerRequest{SigningKey: path}
			for _, mode := range []struct {
				name string
				load func() (crypto.Signer, error)
			}{
				{"direct", func() (crypto.Signer, error) { return manager.CreateSigner(request) }},
				{"bound", func() (crypto.Signer, error) {
					return kms.CreateSignerForPublicKey(manager, request, generated.PublicKey)
				}},
			} {
				b.Run(mode.name, func(b *testing.B) {
					b.ReportAllocs()
					b.ResetTimer()
					for i := 0; i < b.N; i++ {
						if _, err := mode.load(); err != nil {
							b.Fatal(err)
						}
					}
				})
			}
		})
	}
}
