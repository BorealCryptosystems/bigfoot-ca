package composite

import (
	"crypto/x509"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func TestExportCompositeChainInterop(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	root := os.Getenv("BIGFOOT_TEST_COMPOSITE_INTEROP_DIR")
	if root == "" {
		t.Skip("BIGFOOT_TEST_COMPOSITE_INTEROP_DIR is not set")
	}
	for _, profile := range []Profile{MLDSA44Ed25519, MLDSA65P256, MLDSA87P384} {
		fixture := newTestPath(t, profile)
		folder := filepath.Join(root, profileName(profile))
		if err := os.Mkdir(folder, 0755); err != nil {
			t.Fatal(err)
		}
		revoked, err := CreateRevocationListFromIssuer(&x509.RevocationList{
			Number:     big.NewInt(10),
			ThisUpdate: fixture.options.Time.Add(-time.Minute),
			NextUpdate: fixture.options.Time.Add(time.Hour),
			RevokedCertificateEntries: []x509.RevocationListEntry{{
				SerialNumber:   big.NewInt(3),
				RevocationTime: fixture.options.Time.Add(-time.Minute),
			}},
		}, fixture.intermediate, fixture.intermediateKey, fixture.options.DERLimits)
		if err != nil {
			t.Fatal(err)
		}
		artifacts := map[string][]byte{
			"root.der":         fixture.anchor,
			"intermediate.der": fixture.path[0],
			"leaf.der":         fixture.path[1],
			"root.crl":         fixture.crls[0],
			"intermediate.crl": fixture.crls[1],
			"revoked.crl":      revoked,
		}
		for name, contents := range artifacts {
			file, err := os.OpenFile(filepath.Join(folder, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := file.Write(contents); err != nil {
				file.Close()
				t.Fatal(err)
			}
			if err := file.Close(); err != nil {
				t.Fatal(err)
			}
		}
	}
}
