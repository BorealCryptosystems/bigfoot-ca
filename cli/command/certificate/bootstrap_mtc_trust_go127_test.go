// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package certificate

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"flag"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/urfave/cli"

	mtccert "github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func TestBootstrapMTCTrustRequiresIndependentDigest(t *testing.T) {
	caKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	mirrorKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	trust := mtccert.Trust{
		Mode:         mtccert.TrustDirectKey,
		CAID:         []byte{0x81, 0xfd, 0x59, 1},
		MirrorID:     []byte{0x81, 0xfd, 0x59, 2},
		LogNumber:    1,
		CAPublic:     caKey.Public().(*mldsa.PublicKey),
		MirrorPublic: mirrorKey.Public().(*mldsa.PublicKey),
		Now:          time.Now().UTC(),
		Purpose:      x509.ExtKeyUsageServerAuth,
		DNSName:      "example.test",
		Revocation:   mtccert.RevocationByPolicyNotRequired,
		Limits:       mtccert.DefaultLimits(),
	}
	policy, err := transport.EncodeTrustPolicy(trust, nil)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	policyPath := filepath.Join(dir, "policy.json")
	configPath := filepath.Join(dir, "config.db")
	anchorPath := filepath.Join(dir, "anchor.db")
	if err := os.WriteFile(policyPath, policy, 0600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(policy)
	run := func(version, hexDigest string) error {
		set := flag.NewFlagSet("bootstrap-mtc-trust", flag.ContinueOnError)
		set.Bool("public", false, "")
		set.String("policy-version", version, "")
		set.String("policy-sha256", hexDigest, "")
		set.Int64("max-policy-bytes", mtcDefaultPolicyMaxBytes, "")
		if err := set.Parse([]string{policyPath, configPath, anchorPath}); err != nil {
			return err
		}
		return bootstrapMTCTrustAction(cli.NewContext(cli.NewApp(), set, nil))
	}
	if err := run("1", hex.EncodeToString(make([]byte, 32))); err == nil {
		t.Fatal("policy was bootstrapped with a false digest")
	}
	if _, err := os.Stat(configPath); !os.IsNotExist(err) {
		t.Fatalf("false digest created trust state: %v", err)
	}
	if err := run("0", hex.EncodeToString(digest[:])); err == nil {
		t.Fatal("zero trust policy version was accepted")
	}
	if _, err := os.Stat(anchorPath); !os.IsNotExist(err) {
		t.Fatalf("zero version created trust state: %v", err)
	}
	publicSet := flag.NewFlagSet("bootstrap-mtc-trust-public", flag.ContinueOnError)
	publicSet.Bool("public", true, "")
	publicSet.String("policy-version", "1", "")
	publicSet.String("policy-sha256", hex.EncodeToString(digest[:]), "")
	publicSet.Int64("max-policy-bytes", mtcDefaultPolicyMaxBytes, "")
	if err := publicSet.Parse([]string{policyPath, configPath, anchorPath}); err != nil {
		t.Fatal(err)
	}
	if err := bootstrapMTCTrustAction(cli.NewContext(cli.NewApp(),
		publicSet, nil)); err == nil {
		t.Fatal("private v1 policy accepted under explicit public v2 mode")
	}
	if err := run("1", hex.EncodeToString(digest[:])); err != nil {
		t.Fatal(err)
	}
	identity, err := mtccert.TrustStateIdentity(trust)
	if err != nil {
		t.Fatal(err)
	}
	state, err := truststate.Open(configPath, anchorPath, identity,
		int(mtcDefaultPolicyMaxBytes))
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := state.Snapshot()
	if err != nil || snapshot.Version != 1 || snapshot.Digest != digest ||
		!bytes.Equal(snapshot.Payload, policy) {
		t.Fatalf("bootstrap state mismatch: %+v, %v", snapshot, err)
	}
	if err := state.Close(); err != nil {
		t.Fatal(err)
	}
	if err := run("2", hex.EncodeToString(digest[:])); err == nil {
		t.Fatal("existing trust state was reinitialized")
	}
}
