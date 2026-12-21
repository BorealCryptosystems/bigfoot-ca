package composite

import (
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func TestVerifyBouncyCastleCompositeChain(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	root := os.Getenv("BIGFOOT_TEST_COMPOSITE_BC_FIXTURE_DIR")
	if root == "" {
		t.Skip("BIGFOOT_TEST_COMPOSITE_BC_FIXTURE_DIR is not set")
	}
	for _, profile := range []Profile{MLDSA44Ed25519, MLDSA65P256, MLDSA87P384} {
		t.Run(profileName(profile), func(t *testing.T) {
			folder := filepath.Join(root, "bc-"+strings.TrimPrefix(profileName(profile), "id-"))
			read := func(name string) []byte {
				t.Helper()
				contents, err := os.ReadFile(filepath.Join(folder, name))
				if err != nil {
					t.Fatal(err)
				}
				return contents
			}
			anchor := read("root.der")
			path := [][]byte{read("intermediate.der"), read("leaf.der")}
			crls := [][]byte{read("root.crl"), read("intermediate.crl")}
			options := ChainOptions{
				Time:            time.Date(2026, time.December, 5, 12, 0, 0, 0, time.UTC),
				Purpose:         x509.ExtKeyUsageServerAuth,
				DERLimits:       DERLimits{MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000},
				MaxCertificates: 3,
				MaxCRLs:         2,
				MaxPolicyWork:   10000,
				MaxNameWork:     10000,
			}
			chain, err := VerifyChain(anchor, path, crls, options)
			if err != nil || len(chain) != 3 {
				t.Fatalf("Bouncy Castle chain refused: %v", err)
			}
			crls[1] = read("revoked.crl")
			if _, err := VerifyChain(anchor, path, crls, options); !errors.Is(err, ErrChain) {
				t.Fatalf("Bouncy Castle revocation ignored: %v", err)
			}
		})
	}
}
