// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package certificate

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	mtccert "github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/stretchr/testify/require"
	"github.com/urfave/cli"
)

type generationCLIFixture struct {
	key                                *mldsa.PrivateKey
	signer                             *cosign.Signer
	document                           truststate.TrustGenerationV1
	pin, policy, evidence              string
	configuration, anchor, certificate string
	pinDigest                          string
	proof                              truststate.GenerationLogEvidence
}

func newGenerationCLIFixture(t *testing.T) generationCLIFixture {
	t.Helper()
	now := time.Now().UTC()
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	caID := []byte{0x81, 0xfd, 0x59, 1}
	name, err := mtccert.Name(caID)
	require.NoError(t, err)
	signer, err := cosign.NewSigner(name, key)
	require.NoError(t, err)
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	spki, err := x509.MarshalPKIXPublicKey(pub)
	require.NoError(t, err)
	limits := mtccert.DefaultLimits()
	entry, tbs, err := mtccert.BuildEntry(&x509.Certificate{NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		DNSNames: []string{"example.test"}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, spki, caID, 1, 0, limits)
	require.NoError(t, err)
	root := merkle.LeafHash(entry)
	der, err := mtccert.Assemble(tbs, merkle.Proof{Subtree: merkle.Interval{Start: 0, End: 1}}, limits)
	require.NoError(t, err)
	origin, err := mtccert.LogOrigin(caID, 1)
	require.NoError(t, err)
	signature, err := signer.Sign(origin, uint64(now.Unix()), 0, 1, root)
	require.NoError(t, err)
	note, err := cosign.NoteText(origin, 1, root)
	require.NoError(t, err)
	line, err := signer.NoteLine(signature)
	require.NoError(t, err)
	note = append(append(note, '\n'), line...)
	document := truststate.TrustGenerationV1{
		FormatVersion: 1,
		Instance: truststate.TrustInstancePin{FormatVersion: 1, AuthorityID: "cli-test", CAID: caID,
			CAAlgorithm: "ML-DSA-44", CAPublic: signer.Public().Bytes(), MerkleAlgorithm: "RFC9162-SHA256"},
		PolicyVersion: 1, ExpiresAt: now.Add(2 * time.Hour).Unix(), Distribution: "files",
		Validation: truststate.GenerationValidation{Mode: "local"}, LogRange: truststate.GenerationLogRange{First: 1, Last: 1},
		Cosigners:    []truststate.GenerationCosigner{{ID: caID, Role: "issuer", Algorithm: "ML-DSA-44", Public: signer.Public().Bytes(), Required: true}},
		MinimumValid: 1, Revocation: "not-required", Mode: mtccert.TrustDirectKey,
		Purpose: x509.ExtKeyUsageServerAuth, DNSName: "example.test", Limits: limits,
		Logs: []truststate.GenerationLog{{Number: 1, ValidatedAt: now.Unix(),
			Active: []truststate.GenerationLandmark{{Number: 1, Size: 1, ExpiresAt: now.Add(time.Hour).Unix()}},
			Retained: []mtccert.GenericLandmark{{Number: 1, Size: 1, ExpiresAt: now.Add(time.Hour).Unix(),
				Subtrees: []mtccert.GenericTrustedSubtree{{Start: 0, End: 1, Hash: root[:]}}}},
		}},
	}
	dir := t.TempDir()
	pin, err := truststate.EncodeTrustInstancePin(document.Instance)
	require.NoError(t, err)
	hash := sha256.Sum256(pin)
	f := generationCLIFixture{key: key, signer: signer, document: document, pin: filepath.Join(dir, "pin.json"), policy: filepath.Join(dir, "policy.json"),
		evidence: filepath.Join(dir, "evidence.json"), configuration: filepath.Join(dir, "configuration.db"),
		anchor: filepath.Join(dir, "anchor.db"), certificate: filepath.Join(dir, "leaf.der"), pinDigest: hex.EncodeToString(hash[:]),
		proof: truststate.GenerationLogEvidence{Number: 1, Size: 1, Root: root,
			Cosigners: []truststate.GenerationCheckpointEvidence{{ID: caID, Note: note}},
			Subtrees:  []truststate.GenerationSubtreeEvidence{{Landmark: 1, Start: 0, End: 1}}}}
	require.NoError(t, os.WriteFile(f.pin, pin, 0600))
	require.NoError(t, os.WriteFile(f.certificate, der, 0600))
	return f
}

func (f generationCLIFixture) identityFlags() []string {
	return []string{"--instance-pin=" + f.pin, "--instance-pin-sha256=" + f.pinDigest, "--trust-lock-timeout=300s"}
}

func (f generationCLIFixture) writePolicy(t *testing.T) []string {
	t.Helper()
	wire, err := truststate.EncodeTrustGenerationV1(f.document, time.Now().UTC(), 1<<20)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(f.policy, wire, 0600))
	digest := sha256.Sum256(wire)
	identity, err := f.document.Instance.Identity()
	require.NoError(t, err)
	evidence, err := json.Marshal(truststate.GenerationEvidenceV1{FormatVersion: 1, Instance: identity,
		PolicyVersion: f.document.PolicyVersion, Digest: digest, Logs: []truststate.GenerationLogEvidence{f.proof}})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(f.evidence, evidence, 0600))
	return append(f.identityFlags(), "--generation", "--policy-version="+strconv.FormatUint(f.document.PolicyVersion, 10),
		"--policy-sha256="+hex.EncodeToString(digest[:]), "--generation-evidence="+f.evidence)
}

func runGenerationCLI(t *testing.T, command cli.Command, args ...string) ([]byte, error) {
	t.Helper()
	ctx := mtcOptionContext(t, command, args...)
	var output bytes.Buffer
	ctx.App.Writer = &output
	err := cli.HandleAction(command.Action, ctx)
	return output.Bytes(), err
}

func TestGenerationCLIInitialReplacementAndReadOnlyVerification(t *testing.T) {
	f := newGenerationCLIFixture(t)
	flags := f.writePolicy(t)
	bootstrap := func(extra ...string) ([]byte, error) {
		args := append(append([]string(nil), flags...), extra...)
		return runGenerationCLI(t, bootstrapMTCTrustCommand(), append(args, f.policy, f.configuration, f.anchor)...)
	}
	for _, extra := range []string{"--instance-pin-sha256=" + string(bytes.Repeat([]byte("00"), 32)), "--local-landmarks", "--generation-evidence="} {
		_, err := bootstrap(extra)
		require.Error(t, err)
		_, err = os.Stat(f.configuration)
		require.True(t, os.IsNotExist(err), "refused bootstrap left state behind")
		_, err = os.Stat(f.anchor)
		require.True(t, os.IsNotExist(err))
	}
	output, err := bootstrap()
	require.NoError(t, err)
	require.Contains(t, string(output), "installed")
	before := func() [2][32]byte {
		a, err := os.ReadFile(f.configuration)
		require.NoError(t, err)
		b, err := os.ReadFile(f.anchor)
		require.NoError(t, err)
		return [2][32]byte{sha256.Sum256(a), sha256.Sum256(b)}
	}
	hashes := before()
	verifyFlags := append(f.identityFlags(), "--generation", "--log-number=1", "--trust-policy="+f.policy,
		"--trust-state-config="+f.configuration, "--trust-state-anchor="+f.anchor)
	for _, representation := range []string{"standalone", "landmark-relative"} {
		_, err = runGenerationCLI(t, verifyMTCCommand(), append(verifyFlags, "--representation="+representation, f.certificate)...)
		require.NoError(t, err)
	}
	for _, bad := range []string{"--log-number=0", "--log-number=2", "--representation=other", "--crl-file=unused"} {
		_, err = runGenerationCLI(t, verifyMTCCommand(), append(append([]string(nil), verifyFlags...), bad, f.certificate)...)
		require.Error(t, err)
	}
	output, err = runGenerationCLI(t, mtcTrustHeadsCommand(), append(f.identityFlags(), f.configuration, f.anchor)...)
	require.NoError(t, err)
	heads, err := truststate.DecodeGenerationHeads(output, 1<<20)
	require.NoError(t, err)
	require.Equal(t, uint64(1), heads.PolicyVersion)
	require.Len(t, heads.Heads, 1)
	require.Equal(t, uint64(1), heads.Heads[0].Size)
	require.Equal(t, hashes, before(), "offline verification or heads export wrote state")
	_, err = bootstrap()
	require.Error(t, err, "same-version application must not introduce preparation evidence")
	output, err = bootstrap("--generation-evidence=")
	require.NoError(t, err)
	require.Contains(t, string(output), "already consistent")
	require.Equal(t, hashes, before())
	f.document.PolicyVersion++
	f.document.Distribution, f.document.Logs = "none", nil
	flags = f.writePolicy(t)
	output, err = bootstrap("--generation-evidence=")
	require.NoError(t, err)
	require.Contains(t, string(output), "generation 2 installed")
	_, err = runGenerationCLI(t, verifyMTCCommand(), append(verifyFlags, "--representation=landmark-relative", f.certificate)...)
	require.Error(t, err, "empty replacement retained removed roots")
	hashes = before()
	f.document.DNSName = "other.test"
	flags = f.writePolicy(t)
	_, err = bootstrap("--generation-evidence=")
	require.Error(t, err, "same-version changed policy accepted")
	require.Equal(t, hashes, before())
	output, err = runGenerationCLI(t, mtcTrustHeadsCommand(), append(f.identityFlags(), "--new-instance")...)
	require.NoError(t, err)
	heads, err = truststate.DecodeGenerationHeads(output, 1<<20)
	require.NoError(t, err)
	require.Zero(t, heads.PolicyVersion)
	require.Empty(t, heads.Heads)
}
