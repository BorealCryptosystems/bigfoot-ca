package composite

import (
	"crypto/x509"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func BenchmarkParseCompositeCRL1000(b *testing.B) {
	benchmarkParseCompositeCRL(b, 1000)
}

func BenchmarkParseCompositeCRL3000(b *testing.B) {
	benchmarkParseCompositeCRL(b, 3000)
}

func benchmarkParseCompositeCRL(b *testing.B, count int) {
	if !mldsa.Supported {
		b.Skip("composite requires Go 1.27")
	}
	limits := DERLimits{MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10_000}
	key, err := Generate(MLDSA44Ed25519)
	if err != nil {
		b.Fatal(err)
	}
	public, err := key.PublicKey()
	if err != nil {
		b.Fatal(err)
	}
	now := time.Unix(1_700_000_000, 0).UTC()
	issuerDER, err := CreateCertificate(policyTestCertificate(now), nil, public, key, limits)
	if err != nil {
		b.Fatal(err)
	}
	issuer, err := x509.ParseCertificate(issuerDER)
	if err != nil {
		b.Fatal(err)
	}
	entries := make([]x509.RevocationListEntry, count)
	for i := range entries {
		entries[i] = x509.RevocationListEntry{
			SerialNumber:   big.NewInt(int64(i + 1)),
			RevocationTime: now,
		}
	}
	der, err := CreateRevocationList(&x509.RevocationList{
		Number: big.NewInt(1), ThisUpdate: now, NextUpdate: now.Add(time.Hour),
		RevokedCertificateEntries: entries,
	}, issuer, key, limits)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := ParseRevocationList(der, limits); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportMetric(float64(len(der)), "DER-bytes")
}
