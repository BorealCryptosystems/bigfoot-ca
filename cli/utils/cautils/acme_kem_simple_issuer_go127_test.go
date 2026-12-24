//go:build go1.27

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package cautils

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

// The full software build must traverse all 30 non-composite issuers.
// Generate the expected names without consulting provider availability.
func TestACMEKEMSimpleIssuerBinary(t *testing.T) {
	if os.Getenv("BIGFOOT_FULL_ISSUANCE") != "1" {
		t.Skip("full software issuance campaign")
	}
	binary := buildHierarchyCLI(t)
	names := []string{"RSA-3072", "ECDSA-P256", "Ed25519", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}
	for _, mode := range []string{"SLH-DSA", "HashSLH-DSA"} {
		for _, primitive := range []string{"SHA2", "SHAKE"} {
			for _, variant := range []string{"128s", "128f", "192s", "192f", "256s", "256f"} {
				names = append(names, mode+"-"+primitive+"-"+variant)
			}
		}
	}
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			h := mixedKEMHierarchy{root: "classic", issuer: name}
			testKEMWithHierarchy(t, binary, nil, 0, &h)
		})
	}
}

// Import classical issuer types independently of the default key generated
// by ca init. Only the encrypted issuer key is needed on disk.
func classicalKEMIssuer(t *testing.T, dir, name string, cfg *config.Config) authority.Option {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	root, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err)
	var signer crypto.Signer
	switch name {
	case "RSA-3072":
		signer, err = rsa.GenerateKey(rand.Reader, 3072)
	case "Ed25519":
		_, signer, err = ed25519.GenerateKey(rand.Reader)
	case "ECDSA-P256":
		signer, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	default:
		t.Fatal("unknown classical issuer")
	}
	must(err)
	now := time.Now()
	template := func(n int64, cn string) *x509.Certificate {
		return &x509.Certificate{
			SerialNumber: big.NewInt(n), Subject: pkix.Name{CommonName: cn},
			IsCA: true, BasicConstraintsValid: true,
			KeyUsage:  x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(7 * 24 * time.Hour),
		}
	}
	writeCert := func(path string, cert, parent *x509.Certificate, public crypto.PublicKey) *x509.Certificate {
		der, err := x509.CreateCertificate(rand.Reader, cert, parent, public, root)
		must(err)
		must(os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600))
		parsed, err := x509.ParseCertificate(der)
		must(err)
		return parsed
	}
	cfg.Root = []string{filepath.Join(dir, "root.crt")}
	cfg.IntermediateCert = filepath.Join(dir, "issuer.crt")
	cfg.IntermediateKey = filepath.Join(dir, "issuer.key")
	cfg.FederatedRoots = nil
	cfg.AuthorityConfig.Provisioners = nil
	cfg.AuthorityConfig.X509Profile = "classic"
	parent := template(1, "Test root")
	rootCert := writeCert(cfg.Root[0], parent, parent, root.Public())
	issuer := writeCert(cfg.IntermediateCert, template(2, name), rootCert, signer.Public())
	must(issuer.CheckSignatureFrom(rootCert))
	password := []byte(rand.Text())
	t.Cleanup(func() { clear(password) })
	_, err = pemutil.Serialize(signer, pemutil.WithPassword(password), pemutil.ToFile(cfg.IntermediateKey, 0600))
	must(err)
	return authority.WithPassword(password)
}
