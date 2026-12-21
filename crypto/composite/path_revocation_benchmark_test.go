package composite

import (
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

// BenchmarkVerifyExtendedCompositeCRLs measures complete certificate paths
// with signed public fixtures. Fixture loading is outside the timed operation.
func BenchmarkVerifyExtendedCompositeCRLs(b *testing.B) {
	if !mldsa.Supported {
		b.Skip("composite requires Go 1.27")
	}
	root := os.Getenv("BIGFOOT_TEST_COMPOSITE_EXTENDED_BENCH_DIR")
	if root == "" {
		b.Skip("BIGFOOT_TEST_COMPOSITE_EXTENDED_BENCH_DIR is required")
	}
	for _, profile := range []Profile{MLDSA44Ed25519, MLDSA65P256, MLDSA87P384} {
		for _, mode := range []string{"delta", "partial", "indirect"} {
			b.Run(profileName(profile)+"/"+mode, func(b *testing.B) {
				directory := filepath.Join(root, profileName(profile), mode)
				read := func(name string) []byte {
					b.Helper()
					der, err := os.ReadFile(filepath.Join(directory, name))
					if err != nil {
						b.Fatal(err)
					}
					return der
				}
				anchor := read("root.der")
				path := [][]byte{read("intermediate.der"), read("leaf.der")}
				rootCRL := read("root.crl")
				evidence := []RevocationSet{
					{Proofs: []RevocationProof{DirectCRLProof{CompleteDER: rootCRL}}},
				}
				switch mode {
				case "delta":
					evidence = append(evidence, RevocationSet{Proofs: []RevocationProof{
						DirectCRLProof{CompleteDER: read("base.crl"), DeltaDER: read("delta.crl")},
					}})
				case "partial":
					evidence = append(evidence, RevocationSet{Proofs: []RevocationProof{
						DirectCRLProof{CompleteDER: read("first.crl")},
						DirectCRLProof{CompleteDER: read("second.crl")},
					}})
				case "indirect":
					signer := CRLSignerPath{
						Certificates: [][]byte{read("signer.der")},
						Revocation: []RevocationSet{{Proofs: []RevocationProof{
							DirectCRLProof{CompleteDER: rootCRL},
						}}},
					}
					evidence = append(evidence, RevocationSet{Proofs: []RevocationProof{
						IndirectCRLProof{CompleteDER: read("clear.crl"), Signer: signer},
					}})
				}
				options := ChainOptions{
					Time:            time.Date(2026, time.December, 5, 12, 0, 0, 0, time.UTC),
					Purpose:         x509.ExtKeyUsageServerAuth,
					DERLimits:       DERLimits{MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000},
					MaxCertificates: 8,
					MaxCRLs:         5,
					MaxPolicyWork:   10000,
					MaxNameWork:     10000,
				}
				if _, err := VerifyChainWithRevocation(anchor, path, evidence, options); err != nil {
					b.Fatalf("fixture preflight: %v", err)
				}
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					if _, err := VerifyChainWithRevocation(anchor, path, evidence, options); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}
