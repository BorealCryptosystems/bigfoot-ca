package localkey

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func BenchmarkLocalOpenAndSign(b *testing.B) {
	if !mldsa.Supported {
		b.Skip("composite requires Go 1.27")
	}
	for _, profile := range []composite.Profile{
		composite.MLDSA44Ed25519,
		composite.MLDSA65P256,
		composite.MLDSA87P384,
	} {
		name, _ := profile.Name()
		b.Run(name, func(b *testing.B) {
			password := make([]byte, 32)
			if _, err := rand.Read(password); err != nil {
				b.Fatal(err)
			}
			path := filepath.Join(b.TempDir(), "issuer.pem")
			spki, err := CreateEncrypted(path, profile, password)
			if err != nil {
				b.Fatal(err)
			}
			signer, err := OpenEncrypted(path, profile, spki, password)
			if err != nil {
				b.Fatal(err)
			}
			message := []byte("complete certificate to be signed")
			now := time.Now().UTC().Truncate(time.Second)
			root := &x509.Certificate{
				SerialNumber:          big.NewInt(1),
				Subject:               pkix.Name{CommonName: "benchmark root"},
				NotBefore:             now.Add(-time.Hour),
				NotAfter:              now.Add(time.Hour),
				IsCA:                  true,
				BasicConstraintsValid: true,
				KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			}
			limits := composite.DERLimits{MaxBytes: 64 << 10, MaxDepth: 24, MaxElements: 256}
			b.Run("sign-verify", func(b *testing.B) {
				b.ReportAllocs()
				b.ResetTimer()
				for range b.N {
					if _, err := signer.Sign(message, nil); err != nil {
						b.Fatal(err)
					}
				}
			})
			b.Run("open", func(b *testing.B) {
				b.ReportAllocs()
				b.ResetTimer()
				for range b.N {
					if _, err := OpenEncrypted(path, profile, spki, password); err != nil {
						b.Fatal(err)
					}
				}
			})
			b.Run("certificate", func(b *testing.B) {
				b.ReportAllocs()
				b.ResetTimer()
				for range b.N {
					if _, err := signer.CreateCertificate(root, nil, signer.PublicKey(), limits); err != nil {
						b.Fatal(err)
					}
				}
			})
		})
	}
}
