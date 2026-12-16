package composite

import (
	"crypto/x509"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func BenchmarkVerifyCompositeChainAndCRLs(b *testing.B) {
	if !mldsa.Supported {
		b.Skip("composite requires Go 1.27")
	}
	for _, profile := range []Profile{MLDSA44Ed25519, MLDSA65P256, MLDSA87P384} {
		b.Run(profileName(profile), func(b *testing.B) {
			fixture := newTestPath(b, profile)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := VerifyChain(fixture.anchor, fixture.path, fixture.crls, fixture.options); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkVerifyCompositeChainLargeCRL(b *testing.B) {
	if !mldsa.Supported {
		b.Skip("composite requires Go 1.27")
	}
	for _, profile := range []Profile{MLDSA44Ed25519, MLDSA65P256, MLDSA87P384} {
		b.Run(profileName(profile), func(b *testing.B) {
			fixture := newTestPath(b, profile)
			entries := make([]x509.RevocationListEntry, 3000)
			for i := range entries {
				entries[i] = x509.RevocationListEntry{
					SerialNumber:   big.NewInt(int64(1000 + i)),
					RevocationTime: fixture.options.Time.Add(-time.Minute),
				}
			}
			large, err := CreateRevocationListFromIssuer(&x509.RevocationList{
				Number:                    big.NewInt(10),
				ThisUpdate:                fixture.options.Time.Add(-time.Minute),
				NextUpdate:                fixture.options.Time.Add(time.Hour),
				RevokedCertificateEntries: entries,
			}, fixture.intermediate, fixture.intermediateKey, fixture.options.DERLimits)
			if err != nil {
				b.Fatal(err)
			}
			fixture.crls[1] = large
			if _, err := VerifyChain(fixture.anchor, fixture.path, fixture.crls, fixture.options); err != nil {
				b.Fatalf("preflight full path with large CRL: %v", err)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := VerifyChain(fixture.anchor, fixture.path, fixture.crls, fixture.options); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
