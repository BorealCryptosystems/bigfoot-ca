// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package certificate

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/urfave/cli"

	mtccert "github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

// Retrieval opens the public reader before account or order access. Check the
// actual pinned bbolt files, including both rollback records, across that open
// and close. Only authenticated distribution data may advance the watermarks.
func TestMTCOptionPublicRetrievalPreservesTrust(t *testing.T) {
	dir := t.TempDir()
	policy := filepath.Join(dir, "policy.json")
	config := filepath.Join(dir, "config.db")
	anchor := filepath.Join(dir, "anchor.db")
	output := filepath.Join(dir, "result.pem")
	encoded := publicReaderPolicy(t)
	if err := os.WriteFile(policy, encoded, 0600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(encoded)
	bootstrap := bootstrapMTCTrustCommand()
	ctx := mtcOptionContext(t, bootstrap, "--policy-version=1", "--policy-sha256="+hex.EncodeToString(digest[:]),
		"--public", policy, config, anchor)
	if err := cli.HandleAction(bootstrap.Action, ctx); err != nil {
		t.Fatal(err)
	}
	fileDigest := func(name string) [sha256.Size]byte {
		t.Helper()
		data, err := os.ReadFile(name)
		if err != nil || len(data) == 0 {
			t.Fatalf("missing trust state %s: %v", filepath.Base(name), err)
		}
		return sha256.Sum256(data)
	}
	beforeConfig, beforeAnchor := fileDigest(config), fileDigest(anchor)
	_, trust, err := transport.DecodePublicTrustPolicyV2(encoded, time.Now().UTC(), int(mtcDefaultPolicyMaxBytes))
	if err != nil {
		t.Fatal(err)
	}
	for _, representation := range []string{"standalone", "landmark-relative"} {
		t.Run(representation, func(t *testing.T) {
			cmd := retrieveMTCCommand()
			flags := []string{"--public", "--representation=" + representation, "--trust-policy=" + policy,
				"--trust-state-config=" + config, "--trust-state-anchor=" + anchor, "--distribution-timeout=300s",
				"--max-checkpoint-age=1h", "--max-future-skew=1m", "--max-checkpoint-bytes=65536",
				"--max-landmark-bytes=65536", "--max-active-landmarks=8", "--max-tile-requests=32", "--root=unused"}
			args := []string{"directory", "account", filepath.Join(dir, "missing-key"), "order", output}
			state, _, err := openPublicMTCReader(mtcOptionContext(t, cmd, flags...), encoded, trust)
			if err != nil {
				t.Fatal(err)
			}
			if err := state.Close(); err != nil {
				t.Fatal(err)
			}
			check := func() {
				t.Helper()
				if fileDigest(config) != beforeConfig || fileDigest(anchor) != beforeAnchor {
					t.Fatal("preflight altered durable trust state")
				}
				if _, err := os.Stat(output); !os.IsNotExist(err) {
					t.Fatal("preflight created a certificate file")
				}
			}
			check()
			for _, tc := range []struct{ option, expected string }{
				{"--distribution-client-key=", "private distribution options"},
				{"--distribution-timeout=invalid", "invalid public MTC distribution bounds"},
				{"", "read ACME account key"},
			} {
				options := append([]string{}, flags...)
				if tc.option != "" {
					options = append(options, tc.option)
				}
				all := append(options, args...)
				err := cli.HandleAction(cmd.Action, mtcOptionContext(t, cmd, all...))
				if err == nil || !strings.Contains(err.Error(), tc.expected) {
					t.Errorf("expected %q before order access, got %v", tc.expected, err)
				}
				check()
			}
		})
	}
}

func publicReaderPolicy(t *testing.T) []byte {
	t.Helper()
	now := time.Now().UTC()
	public, rootKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(2 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, public, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	mirror, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	id := []byte{0x81, 0xfd, 0x59, 1}
	subject, err := mtccert.IssuerName(id)
	if err != nil {
		t.Fatal(err)
	}
	capability, err := mtccert.EncodeMTCACapability(1, 1024)
	if err != nil {
		t.Fatal(err)
	}
	const prefix = "https://ca.example.test"
	urls, err := transport.EncodeC2SPPrefixURLs([]string{prefix})
	if err != nil {
		t.Fatal(err)
	}
	issuerTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		RawSubject:            subject,
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		SubjectKeyId:          id,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		ExtraExtensions: []pkix.Extension{
			{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 38}, Critical: true, Value: capability},
			{Id: transport.C2SPPrefixURLObjectID(), Value: urls},
		},
	}
	issuerDER, err := x509.CreateCertificate(rand.Reader, issuerTemplate, root, issuer.Public(), rootKey)
	if err != nil {
		t.Fatal(err)
	}
	policy := transport.PublicTrustPolicyV2{
		FormatVersion:        2,
		PolicyVersion:        1,
		ExpiresAt:            now.Add(time.Hour).Unix(),
		CAPrefixURL:          prefix,
		MirrorPrefixURL:      "https://mirror.example.test/c2sp",
		CRLURL:               prefix + "/crl",
		Mode:                 mtccert.TrustPKIX,
		CAID:                 id,
		MirrorID:             []byte{0x81, 0xfd, 0x59, 2},
		LogNumber:            1,
		CAPublic:             issuer.Public().(*mldsa.PublicKey).Bytes(),
		MirrorPublic:         mirror.Public().(*mldsa.PublicKey).Bytes(),
		Purpose:              x509.ExtKeyUsageServerAuth,
		MaxCRLBytes:          1 << 20,
		MaxCRLEntries:        1024,
		CACertificateDER:     issuerDER,
		RootsDER:             [][]byte{rootDER},
		TransportRootsDER:    [][]byte{rootDER},
		MaxChainCertificates: 2,
		MaxChainBytes:        1 << 20,
		MaxNameWork:          1024,
		MaxPolicyWork:        1024,
		Limits:               mtccert.DefaultLimits(),
	}
	raw, err := transport.EncodePublicTrustPolicyV2(policy, now, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
