// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/stretchr/testify/require"
)

type generationContinuityFixture struct {
	cfg                 *config.Config
	document            truststate.TrustGenerationV1
	heads               truststate.GenerationHeadsV1
	payload, references []byte
	now                 time.Time
}

func newGenerationContinuityFixture(t *testing.T, driver string, family bool) generationContinuityFixture {
	t.Helper()
	cfg := mtcFamilyInitConfig(t, driver)
	if !family {
		cfg.MTC.LastLogNumber, cfg.MTC.MaxActiveLandmarks = 0, 0
	}
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	cfg.MTC.CAPublic = key.Public().(*mldsa.PublicKey).Bytes()
	owner, err := db.OpenForRole(cfg.DB)
	require.NoError(t, err)
	require.NoError(t, ensureAuthorityRole(owner, cfg, &options{initializeLocalStore: true}))
	origin, err := certificate.LogOrigin(cfg.MTC.CAID, 1)
	require.NoError(t, err)
	var journal *ledger.NoSQLJournal
	if family {
		logs, err := openConfiguredMTCFamily(t.Context(), owner, cfg.MTC)
		require.NoError(t, err)
		journal, err = logs.Journal(t.Context(), 1, 65535, 65535)
		require.NoError(t, err)
	} else {
		journal, err = ledger.OpenLocalNoSQLJournal(owner, origin, cfg.MTC.MaxEntries, 65535, 65535)
		require.NoError(t, err)
	}
	var roots []merkle.Hash
	for i := range 2 {
		entry, err := merkle.MarshalLogEntry(merkle.LogEntry{Type: 1, Data: []byte{byte(i + 1)}})
		require.NoError(t, err)
		roots = append(roots, merkle.LeafHash(entry))
		index, err := journal.AppendAuthorizedIssuance([32]byte{byte(i + 1)}, func(uint64) ([]byte, []byte, error) {
			return entry, entry, nil
		}, func(actual uint64, receipt []byte) error {
			if actual != uint64(i) || !bytes.Equal(receipt, entry) {
				return truststate.ErrState
			}
			return nil
		})
		require.NoError(t, err)
		require.Equal(t, uint64(i), index)
	}
	head, err := journal.State()
	require.NoError(t, err)
	require.NoError(t, owner.Shutdown())
	now := time.Now().UTC().Truncate(time.Second)
	name, err := certificate.Name(cfg.MTC.CAID)
	require.NoError(t, err)
	signer, err := cosign.NewSigner(name, key)
	require.NoError(t, err)
	signed, err := signer.Sign(origin, uint64(now.Unix()), 0, head.Size, head.Root)
	require.NoError(t, err)
	note, err := cosign.NoteText(origin, head.Size, head.Root)
	require.NoError(t, err)
	line, err := signer.NoteLine(signed)
	require.NoError(t, err)
	note = append(append(note, '\n'), line...)
	document := truststate.TrustGenerationV1{
		FormatVersion: 1,
		Instance: truststate.TrustInstancePin{FormatVersion: 1, AuthorityID: cfg.AuthorityConfig.AuthorityID,
			CAID: cfg.MTC.CAID, CAAlgorithm: "ML-DSA-44", CAPublic: cfg.MTC.CAPublic, MerkleAlgorithm: "RFC9162-SHA256"},
		PolicyVersion: 2, ExpiresAt: now.Add(time.Hour).Unix(), Distribution: "files",
		Validation: truststate.GenerationValidation{Mode: "local"}, LogRange: truststate.GenerationLogRange{First: 1, Last: 1},
		Cosigners:    []truststate.GenerationCosigner{{ID: cfg.MTC.CAID, Role: "issuer", Algorithm: "ML-DSA-44", Public: cfg.MTC.CAPublic, Required: true}},
		MinimumValid: 1, Revocation: "not-required", Mode: certificate.TrustDirectKey,
		Purpose: x509.ExtKeyUsageServerAuth, DNSName: "example.test", Limits: certificate.DefaultLimits(),
		Logs: []truststate.GenerationLog{{Number: 1, ValidatedAt: now.Unix(),
			Active: []truststate.GenerationLandmark{{Number: 1, Size: 2, ExpiresAt: now.Add(time.Hour).Unix()}},
			Retained: []certificate.GenericLandmark{{Number: 1, Size: 2, ExpiresAt: now.Add(time.Hour).Unix(),
				Subtrees: []certificate.GenericTrustedSubtree{{Start: 0, End: 1, Hash: roots[0][:]}, {Start: 1, End: 2, Hash: roots[1][:]}}}},
		}},
	}
	payload, err := truststate.EncodeTrustGenerationV1(document, now, 1<<20)
	require.NoError(t, err)
	identity, err := document.Instance.Identity()
	require.NoError(t, err)
	references, err := json.Marshal(truststate.GenerationEvidenceV1{FormatVersion: 1, Instance: identity, PolicyVersion: 2,
		Digest: sha256.Sum256(payload), Logs: []truststate.GenerationLogEvidence{{Number: 1, Size: 2, Root: head.Root,
			Cosigners: []truststate.GenerationCheckpointEvidence{{ID: cfg.MTC.CAID, Note: note}}}}})
	require.NoError(t, err)
	return generationContinuityFixture{cfg: cfg, document: document, payload: payload, references: references, now: now,
		heads: truststate.GenerationHeadsV1{Instance: identity, PolicyVersion: 1, Digest: [32]byte{1},
			Heads: []truststate.GenerationHead{{Log: 1, Size: 1, Root: roots[0]}}}}
}

func TestMTCGenerationContinuityFromConfiguredStore(t *testing.T) {
	for _, variant := range []struct {
		driver string
		family bool
	}{{"bbolt", false}, {"bbolt", true}, {"badger", true}, {"badgerv2", true}} {
		t.Run(variant.driver+map[bool]string{true: "/family", false: "/single"}[variant.family], func(t *testing.T) {
			f := newGenerationContinuityFixture(t, variant.driver, variant.family)
			data, err := BuildConfiguredMTCGenerationContinuity(t.Context(), f.cfg, f.heads, f.payload, f.references, f.now, 1<<20)
			require.NoError(t, err)
			var evidence truststate.GenerationEvidenceV1
			require.NoError(t, json.Unmarshal(data, &evidence))
			require.Len(t, evidence.Logs, 1)
			proof := evidence.Logs[0]
			require.True(t, merkle.VerifyConsistency(2, 0, 1, proof.PreviousConsistency, f.heads.Heads[0].Root, proof.Root))
			require.Len(t, proof.Subtrees, 2)
			for i, subtree := range proof.Subtrees {
				var root merkle.Hash
				copy(root[:], f.document.Logs[0].Retained[0].Subtrees[i].Hash)
				require.True(t, merkle.VerifyConsistency(2, subtree.Start, subtree.End, subtree.Consistency, root, proof.Root))
			}
			bad := f.heads
			bad.Instance[0] ^= 1
			_, err = BuildConfiguredMTCGenerationContinuity(t.Context(), f.cfg, bad, f.payload, f.references, f.now, 1<<20)
			require.Error(t, err)
			changed := *f.cfg
			m := *f.cfg.MTC
			changed.MTC = &m
			m.ProvisionerID = "foreign"
			_, err = BuildConfiguredMTCGenerationContinuity(t.Context(), &changed, f.heads, f.payload, f.references, f.now, 1<<20)
			require.Error(t, err)
			_, err = BuildConfiguredMTCGenerationContinuity(t.Context(), f.cfg, f.heads, f.payload, nil, f.now, 1<<20)
			require.Error(t, err)
			for _, invalid := range [][]byte{append([]byte(" "), f.references...), bytes.Replace(f.references, []byte("\"PolicyVersion\":2"), []byte("\"PolicyVersion\":3"), 1), append(f.references[:len(f.references)-1:len(f.references)-1], []byte(",\"Unknown\":1}")...)} {
				_, err = BuildConfiguredMTCGenerationContinuity(t.Context(), f.cfg, f.heads, f.payload, invalid, f.now, 1<<20)
				require.Error(t, err)
			}
			cancelled, cancel := context.WithCancel(t.Context())
			cancel()
			_, err = BuildConfiguredMTCGenerationContinuity(cancelled, f.cfg, f.heads, f.payload, f.references, f.now, 1<<20)
			require.ErrorIs(t, err, context.Canceled)
			// Reopening reads the same source, with no new append or signature.
			again, err := BuildConfiguredMTCGenerationContinuity(t.Context(), f.cfg, f.heads, f.payload, f.references, f.now, 1<<20)
			require.NoError(t, err)
			require.Equal(t, data, again)
			f.document.Distribution, f.document.Logs = "none", nil
			payload, err := truststate.EncodeTrustGenerationV1(f.document, f.now, 1<<20)
			require.NoError(t, err)
			empty, err := BuildConfiguredMTCGenerationContinuity(t.Context(), nil, f.heads, payload, nil, f.now, 1<<20)
			require.NoError(t, err)
			require.Empty(t, empty)
		})
	}
}

func TestMTCGenerationContinuityCLI(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		t.Skip("requires the real client CLI binary")
	}
	f := newGenerationContinuityFixture(t, "bbolt", true)
	dir := t.TempDir()
	configPath := filepath.Join(dir, "ca.json")
	require.NoError(t, f.cfg.Save(configPath))
	heads, err := truststate.EncodeGenerationHeads(f.heads, 1<<20)
	require.NoError(t, err)
	write := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, data, 0600))
		return path
	}
	headsPath, policyPath, referencesPath := write("heads", heads), write("policy.json", f.payload), write("references.json", f.references)
	run := func(extra ...string) ([]byte, error) {
		args := []string{"certificate", "mtc-trust-continuity", headsPath, policyPath, "--ca-config", configPath, "--checkpoint-references", referencesPath}
		return exec.CommandContext(t.Context(), binary, append(args, extra...)...).CombinedOutput()
	}
	output, err := run()
	require.NoError(t, err, "%s", output)
	expected, err := BuildConfiguredMTCGenerationContinuity(t.Context(), f.cfg, f.heads, f.payload, f.references, time.Now(), 1<<20)
	require.NoError(t, err)
	require.Equal(t, expected, output)
	_, err = run("--max-policy-bytes=16")
	require.Error(t, err)
	_, err = run("--generation-timeout=0s")
	require.Error(t, err)
}
