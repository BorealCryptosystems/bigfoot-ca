// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/ratest"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/mirror"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/stretchr/testify/require"
)

func configureMTCMirrorPolicyFixture(t *testing.T, cfg *config.Config) {
	t.Helper()
	caKey, err := mldsa.NewPublicKey(mldsa.MLDSA44(), cfg.MTC.CAPublic)
	require.NoError(t, err)
	mirrorKey, err := mldsa.NewPublicKey(mldsa.MLDSA44(), cfg.MTC.MirrorPublic)
	require.NoError(t, err)
	policy := lifecycleGenericPolicy(cfg.AuthorityConfig.AuthorityID, certificate.Trust{
		Mode: certificate.TrustDirectKey, CAID: cfg.MTC.CAID, LogNumber: cfg.MTC.LogNumber,
		CAPublic: caKey, MirrorID: cfg.MTC.MirrorID, MirrorPublic: mirrorKey,
		Revocation: certificate.RevocationByPolicyNotRequired, Limits: certificate.DefaultLimits(),
	})
	writeMTCMirrorPolicyFixture(t, cfg, policy)
	cfg.MTC.TransportTimeout = &provisioner.Duration{Duration: 300 * time.Second}
	cfg.CRL = &config.CRLConfig{
		Enabled: true, CacheDuration: &provisioner.Duration{Duration: 10 * time.Minute},
	}
}

func writeMTCMirrorPolicyFixture(t *testing.T, cfg *config.Config, policy transport.GenericTrustPolicyV1) {
	t.Helper()
	data, _, err := transport.EncodeGenericTrustPolicyV1(policy, time.Now(), cfg.MTC.Lifecycle.MaxPolicyBytes)
	require.NoError(t, err)
	cfg.MTC.Lifecycle.PolicyFile = filepath.Join(t.TempDir(), "policy.json")
	require.NoError(t, os.WriteFile(cfg.MTC.Lifecycle.PolicyFile, data, 0600))
	digest := sha256.Sum256(data)
	cfg.MTC.Lifecycle.PolicyDigest = bytes.Clone(digest[:])
}

func copyMTCMirrorConfig(cfg *config.Config) *config.Config {
	next := *cfg
	mtc := *cfg.MTC
	next.MTC = &mtc
	if cfg.MTC.Lifecycle != nil {
		lifecycle := *cfg.MTC.Lifecycle
		mtc.Lifecycle = &lifecycle
	}
	return &next
}

func TestMTCMirrorChangeLifecycleCLI(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CA_BIN")
	if binary == "" {
		t.Skip("BIGFOOT_CA_BIN is required for the real mirror-change CLI integration")
	}
	runConfiguredMTCServiceCaseWithMirrorHook(t, nil, func(cfg *config.Config) {
		configureMTCMirrorPolicyFixture(t, cfg)
	}, nil, nil, func(t *testing.T, cfg *config.Config, server tls.Certificate, leaf []byte, fixture mtcMirrorRestart) {
		dir := ratest.Directory(t)
		before := snapshotMTCJournal(t, cfg)
		require.Greater(t, len(before), 10)
		oldFile := filepath.Join(dir, "old-ca.json")
		require.NoError(t, cfg.Save(oldFile))
		next := copyMTCMirrorConfig(cfg)
		key, err := mldsa.GenerateKey(mldsa.MLDSA44())
		require.NoError(t, err)
		next.MTC.MirrorID = []byte{3}
		next.MTC.MirrorPublic = key.Public().(*mldsa.PublicKey).Bytes()
		service, _, _, _ := mtcLabFixture(t)
		service.Role = "mirror"
		service.MaxEntries = cfg.MTC.MaxEntries
		service.FencedProtocol = isSQLAuthorityStore(cfg.DB)
		service.CAID, service.CAPublic, service.LogNumber = cfg.MTC.CAID, cfg.MTC.CAPublic, cfg.MTC.LogNumber
		service.MirrorID, service.MirrorPublic = next.MTC.MirrorID, next.MTC.MirrorPublic
		service.MirrorLogPath, service.MirrorStatePath = fixture.LogPath, fixture.StatePath
		encoded, err := pemutil.Serialize(key, pemutil.WithPassword([]byte("password")))
		require.NoError(t, err)
		service.MirrorSigningKey = filepath.Join(dir, "replacement-key.pem")
		require.NoError(t, os.WriteFile(service.MirrorSigningKey, pem.EncodeToMemory(encoded), 0600))
		for _, mode := range []string{"capacity", "protocol"} {
			t.Run("prepare rejects changed "+mode, func(t *testing.T) {
				invalid := service
				if mode == "capacity" {
					invalid.MaxEntries++
				} else {
					invalid.FencedProtocol = !invalid.FencedProtocol
				}
				data, err := json.Marshal(invalid)
				require.NoError(t, err)
				_, err = PrepareMTCMirrorChange(t.Context(), cfg, data, []byte("password"))
				require.ErrorContains(t, err, "capacity and protocol mode")
				require.Equal(t, before, snapshotMTCJournal(t, cfg))
			})
		}
		wire, err := json.Marshal(service)
		require.NoError(t, err)
		serviceFile, passwordFile := filepath.Join(dir, "mirror.json"), filepath.Join(dir, "password")
		require.NoError(t, os.WriteFile(serviceFile, wire, 0600))
		require.NoError(t, os.WriteFile(passwordFile, []byte("password"), 0600))
		note := mtcMirrorCommandOutput(t, binary, "mtc", "prepare-mirror", oldFile, serviceFile, passwordFile)
		require.NotEmpty(t, note)
		readNote := mtcMirrorCommandOutput(t, binary, "mtc", "read-mirror-checkpoint", serviceFile)
		require.Equal(t, note, readNote, "a lost preparation result is observable without a password or repeated effect")
		require.Equal(t, before, snapshotMTCJournal(t, cfg), "preparing a mirror cannot mutate the CA journal")

		policyBytes, err := os.ReadFile(cfg.MTC.Lifecycle.PolicyFile)
		require.NoError(t, err)
		policy, _, err := transport.DecodeGenericTrustPolicyV1(policyBytes, time.Now(), cfg.MTC.Lifecycle.MaxPolicyBytes)
		require.NoError(t, err)
		policy.PolicyVersion++
		policy.Limits.MaxCosignatures = 3
		policy.Cosigners = append(policy.Cosigners, transport.GenericPolicyCosigner{
			ID: next.MTC.MirrorID, Role: "mirror", Algorithm: "ML-DSA-44", Public: next.MTC.MirrorPublic,
		})
		writeMTCMirrorPolicyFixture(t, next, policy)
		for _, bad := range []struct {
			name string
			edit func(*config.Config)
		}{
			{name: "same mirror ID", edit: func(c *config.Config) { c.MTC.MirrorID = cfg.MTC.MirrorID }},
			{name: "foreign log", edit: func(c *config.Config) { c.MTC.LogNumber++ }},
			{name: "changed capacity", edit: func(c *config.Config) { c.MTC.MaxEntries++ }},
			{name: "untrusted policy", edit: func(c *config.Config) { c.MTC.Lifecycle.PolicyDigest = make([]byte, 32) }},
			{name: "reset trust stores", edit: func(c *config.Config) { c.MTC.Lifecycle.PolicyFile = "" }},
		} {
			t.Run(bad.name, func(t *testing.T) {
				invalid := copyMTCMirrorConfig(next)
				bad.edit(invalid)
				_, err := ChangeMTCMirror(t.Context(), cfg, invalid, note)
				require.Error(t, err)
				require.Equal(t, before, snapshotMTCJournal(t, cfg))
			})
		}
		_, err = ChangeMTCMirror(t.Context(), cfg, next, nil)
		require.Error(t, err, "a nonempty journal needs the synchronized mirror's signed head")
		valid, err := service.validate()
		require.NoError(t, err)
		signer, err := cosign.NewSigner(valid.mirrorName, key)
		require.NoError(t, err)
		replica, err := mirror.Open(fixture.LogPath, fixture.StatePath, valid.origin, valid.caName, valid.caPublic, signer, 8, 2)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, replica.Close()) })
		next.MTC.MirrorURL = fixture.Serve(replica)
		nextFile, noteFile := filepath.Join(dir, "next-ca.json"), filepath.Join(dir, "checkpoint.note")
		require.NoError(t, next.Save(nextFile))
		require.NoError(t, os.WriteFile(noteFile, note, 0600))
		output := mtcMirrorCommandOutput(t, binary, "mtc", "change-mirror", oldFile, nextFile, noteFile)
		var result MTCMirrorChange
		require.NoError(t, json.Unmarshal(output, &result))
		require.Equal(t, cfg.AuthorityConfig.AuthorityID, result.Authority.String())
		after := snapshotMTCJournal(t, cfg)
		oldMirrorHash := sha256.Sum256(cfg.MTC.MirrorID)
		historyKey := string(append([]byte("historical-mirror-v1/"), oldMirrorHash[:]...))
		_, previouslyRecorded := before[historyKey]
		require.False(t, previouslyRecorded)
		var historical struct {
			Version int                     `json:"version"`
			Journal ledger.JournalIdentity  `json:"journal"`
			Mirror  ledger.HistoricalMirror `json:"mirror"`
		}
		require.NoError(t, json.Unmarshal(after[historyKey], &historical))
		require.Equal(t, 1, historical.Version)
		require.Equal(t, result.Journal, historical.Journal)
		require.Equal(t, cfg.MTC.MirrorID, historical.Mirror.ID)
		require.Equal(t, cfg.MTC.MirrorPublic, historical.Mirror.Public)
		require.Equal(t, result.Head.Size, historical.Mirror.Through)
		delete(after, historyKey)
		oldNote, hadNote := before["published-checkpoint"]
		require.True(t, hadNote)
		newNote, hasNote := after["published-checkpoint"]
		require.True(t, hasNote)
		require.Greater(t, len(newNote), 40)
		require.Equal(t, oldNote[:40], newNote[:40], "mirror change retains the exact published head")
		require.Equal(t, note, newNote[40:], "only the explicitly authenticated replacement note is installed")
		after["published-checkpoint"] = oldNote
		require.NotEmpty(t, before["LDP-v3"])
		require.Equal(t, before["LDP-v3"], before["LDP-v3-receipt"])
		require.NotEmpty(t, after["LDP-v3"])
		require.Equal(t, after["LDP-v3"], after["LDP-v3-receipt"])
		require.NotEqual(t, before["LDP-v3"], after["LDP-v3"])
		require.NotContains(t, after, "LDP-v3-previous")
		// Only the obsolete attestations change. Check the envelope itself
		// through the ledger's authenticated domain when reopening below.
		for _, k := range []string{"LDP-v3", "LDP-v3-receipt", "LDP-v3-previous"} {
			delete(before, k)
			delete(after, k)
		}
		require.Equal(t, before, after, "mirror change must preserve all entries, certificates and historical proofs")
		_, err = ChangeMTCMirror(t.Context(), cfg, next, note)
		require.Error(t, err, "obsolete configuration must not replay a completed change")
		proveMTCMirrorChangeRestart(t, next, server, leaf, result)
		*cfg = *next
	})
}

func mtcMirrorCommandOutput(t *testing.T, binary string, args ...string) []byte {
	t.Helper()
	command := exec.CommandContext(t.Context(), binary, args...)
	output, err := command.Output()
	if failure, ok := err.(*exec.ExitError); ok {
		t.Fatalf("MTC mirror command failed: %v: %s", failure, failure.Stderr)
	}
	require.NoError(t, err)
	return output
}

func proveMTCMirrorChangeRestart(t *testing.T, cfg *config.Config, server tls.Certificate, oldLeaf []byte, change MTCMirrorChange) {
	t.Helper()
	reopened, err := New(cfg, WithTLSConfig(&tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{server}}))
	require.NoError(t, err)
	defer func() { require.NoError(t, reopened.Stop()) }()
	store, err := ledger.OpenLDPStore(reopened.mtc.runtime.Journal)
	require.NoError(t, err)
	retired, token, err := store.LDPSelection(t.Context())
	require.NoError(t, err)
	require.NotEmpty(t, token)
	require.True(t, retired.Retired)
	require.Empty(t, retired.Note)
	require.NotEmpty(t, retired.Positions)
	participant, err := reopened.MTCParticipant()
	require.NoError(t, err)
	identity, err := participant.MTCIdentity()
	require.NoError(t, err)
	require.Equal(t, change.Journal.Domain, identity.Domain)
	require.Equal(t, change.MirrorID, identity.MirrorID)
	previous, err := reopened.mtc.gate.validator.VerifyPrevious(t.Context(), oldLeaf)
	require.NoError(t, err, "retained public proof under explicitly retained old trust")
	now := time.Now().UTC()
	requestID := [32]byte{200}
	_, err = reopened.mtc.runtime.Issuer.SubmitContext(t.Context(), requestID, &x509.Certificate{
		Subject: previous.Subject, IPAddresses: previous.IPAddresses,
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(15 * time.Minute),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, previous.RawSubjectPublicKeyInfo)
	require.NoError(t, err)
	advanced, err := reopened.mtc.runtime.Worker.Step(t.Context())
	require.NoError(t, err)
	require.True(t, advanced)
	issued, err := reopened.mtc.runtime.Issuer.Complete(t.Context(), requestID, now)
	require.NoError(t, err)
	current, err := reopened.mtc.gate.validator.VerifyPrevious(t.Context(), issued)
	require.NoError(t, err, "the new mirror must cosign new issuance in the same journal")
	require.NotEqual(t, previous.SerialNumber, current.SerialNumber)
	head, err := reopened.mtc.runtime.Journal.State()
	require.NoError(t, err)
	require.Equal(t, change.Head.Size+1, head.Size)
	require.Equal(t, change.Head.Origin, head.Origin)
}
