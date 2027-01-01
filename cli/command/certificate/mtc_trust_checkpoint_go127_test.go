// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package certificate

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	mtccert "github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ldp"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/stretchr/testify/require"
)

func generationFilePolicy(t *testing.T) generationCLIFixture {
	t.Helper()
	f := newGenerationCLIFixture(t)
	f.document.Continuity = &truststate.ContinuityPolicy{Sources: []string{"files", "c2sp-private"}, AllowBootstrap: true, MaxAgeSeconds: 3600}
	flags := f.writePolicy(t)
	_, err := runGenerationCLI(t, bootstrapMTCTrustCommand(), append(flags, f.policy, f.configuration, f.anchor)...)
	require.NoError(t, err)
	return f
}

func (f generationCLIFixture) snapshotFiles(t *testing.T) [2][32]byte {
	t.Helper()
	a, err := os.ReadFile(f.configuration)
	require.NoError(t, err)
	b, err := os.ReadFile(f.anchor)
	require.NoError(t, err)
	return [2][32]byte{sha256.Sum256(a), sha256.Sum256(b)}
}

func TestGenerationCheckpointCLI(t *testing.T) {
	t.Run("committed but observation failed", func(t *testing.T) {
		var out bytes.Buffer
		cause := errors.Join(truststate.ErrHeadAdvanced, truststate.ErrGenerationObservationFailed, context.Canceled)
		err := writeCheckpointOutcome(&out, truststate.HeadAdvanced, cause)
		require.ErrorIs(t, err, truststate.ErrHeadAdvanced)
		require.ErrorIs(t, err, truststate.ErrGenerationObservationFailed)
		require.ErrorIs(t, err, context.Canceled)
		require.ErrorContains(t, err, "HEAD_ADVANCED")
		require.ErrorContains(t, err, "GENERATION_OBSERVATION_FAILED")
		require.Empty(t, out.Bytes())
	})
	f := newGenerationCLIFixture(t)
	other := newGenerationCLIFixture(t)
	witnessID := []byte{0x81, 0xfd, 0x59, 2}
	witnessName, err := mtccert.Name(witnessID)
	require.NoError(t, err)
	witness, err := cosign.NewSigner(witnessName, other.key)
	require.NoError(t, err)
	f.document.Cosigners = append(f.document.Cosigners, truststate.GenerationCosigner{ID: witnessID, Role: "witness", Algorithm: "ML-DSA-44", Public: witness.Public().Bytes()})
	f.document.Continuity = &truststate.ContinuityPolicy{Sources: []string{"files", "c2sp-private"}, AllowBootstrap: true, MaxAgeSeconds: 3600}
	_, err = runGenerationCLI(t, bootstrapMTCTrustCommand(), append(f.writePolicy(t), f.policy, f.configuration, f.anchor)...)
	require.NoError(t, err)
	policy, err := os.ReadFile(f.policy)
	require.NoError(t, err)
	proof := signedNextCheckpoint(t, f, policy)
	root := proof.Log.Root
	packet := filepath.Join(t.TempDir(), "packet.json")
	run := func(p truststate.GenerationLiveEvidenceV1, options ...string) ([]byte, error) {
		t.Helper()
		wire, err := json.Marshal(p)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(packet, wire, 0600))
		args := append(f.identityFlags(), "--log-number=1")
		args = append(args, options...)
		return runGenerationCLI(t, mtcTrustCheckpointCommand(), append(args, packet, f.configuration, f.anchor)...)
	}
	before := f.snapshotFiles(t)
	for i, opts := range [][]string{nil, {"--apply", "--preview"}, {"--preview", "--log-number=2"}, {"--apply", "--log-number=0"}, {"--preview", "--crl-file=other"}, {"--apply", "--generation-timeout=0s"}, {"--apply", "--max-policy-bytes=1"}} {
		_, err = run(proof, opts...)
		switch i {
		case 2:
			require.ErrorIs(t, err, truststate.ErrState)
		case 4:
			require.ErrorContains(t, err, "--crl-file is not applicable")
		case 6:
			require.ErrorContains(t, err, "MTC file exceeds configured limit")
		default:
			require.ErrorContains(t, err, "exactly one of --preview or --apply")
		}
	}
	wrong := proof
	wrong.Source = "c2sp-private"
	_, err = run(wrong, "--apply")
	require.ErrorIs(t, err, truststate.ErrState)
	wrong = proof
	wrong.Log.PreviousConsistency = nil
	_, err = run(wrong, "--apply")
	require.ErrorIs(t, err, truststate.ErrContinuityProof)
	wrong = proof
	wrong.Log.Subtrees = f.proof.Subtrees
	_, err = run(wrong, "--apply")
	require.ErrorIs(t, err, truststate.ErrState)
	origin, err := mtccert.LogOrigin(f.document.Instance.CAID, 1)
	require.NoError(t, err)
	for _, scenario := range []string{"valid", "invalid", "expired", "future"} {
		when := time.Now()
		switch scenario {
		case "expired":
			when = when.Add(-2 * time.Hour)
		case "future":
			when = when.Add(2 * time.Hour)
		}
		sig, err := witness.Sign(origin, uint64(when.Unix()), 0, 2, root)
		require.NoError(t, err)
		if scenario == "invalid" {
			sig.Bytes[0] ^= 1
		}
		line, err := witness.NoteLine(sig)
		require.NoError(t, err)
		text, err := cosign.NoteText(origin, 2, root)
		require.NoError(t, err)
		option := proof
		option.Log.Cosigners = append([]truststate.GenerationCheckpointEvidence(nil), proof.Log.Cosigners...)
		option.Log.Cosigners = append(option.Log.Cosigners, truststate.GenerationCheckpointEvidence{ID: witnessID, Note: append(append(text, '\n'), line...)})
		_, err = run(option, "--preview")
		// An invalid, expired or future optional vote cannot veto a valid quorum.
		require.NoError(t, err, scenario)
		withoutRequired := option
		withoutRequired.Log.Cosigners = option.Log.Cosigners[len(option.Log.Cosigners)-1:]
		_, err = run(withoutRequired, "--preview")
		require.Error(t, err, scenario)
		require.Equal(t, before, f.snapshotFiles(t))
		t.Log("files optional witness", scenario)
	}
	out, err := run(proof, "--preview")
	require.NoError(t, err)
	require.Contains(t, string(out), "No write")
	require.Equal(t, before, f.snapshotFiles(t))
	out, err = run(proof, "--apply")
	require.NoError(t, err)
	require.Equal(t, "MTC checkpoint accepted. Head advanced.\n", string(out))
	reconfirmation := proof
	reconfirmation.Log.PreviousConsistency = nil
	reconfirmation.Log.Partition = nil
	out, err = run(reconfirmation, "--apply")
	require.NoError(t, err)
	require.Equal(t, "MTC checkpoint accepted. Current head confirmed at the same size.\n", string(out))
	headsRaw, err := runGenerationCLI(t, mtcTrustHeadsCommand(), append(f.identityFlags(), f.configuration, f.anchor)...)
	require.NoError(t, err)
	heads, err := truststate.DecodeGenerationHeads(headsRaw, 1<<20)
	require.NoError(t, err)
	require.Len(t, heads.Heads, 1)
	require.Equal(t, root, heads.Heads[0].Root)
	require.Equal(t, uint64(2), heads.Heads[0].Size)
	current := f.snapshotFiles(t)
	wrong = proof
	wrong.Log = f.proof
	wrong.Log.Subtrees = nil
	_, err = run(wrong, "--apply")
	require.ErrorIs(t, err, truststate.ErrOlderCheckpoint)
	require.Equal(t, current, f.snapshotFiles(t))

	// A valid contradictory cosignature must trip the journal alarm.
	otherRoot := merkle.LeafHash([]byte("different signed root"))
	fork := signedCheckpointAt(t, f, policy, otherRoot)
	_, err = run(fork, "--apply")
	require.ErrorIs(t, err, truststate.ErrDivergence)
	_, err = run(reconfirmation, "--preview")
	require.ErrorIs(t, err, truststate.ErrDivergence)

	// Preserve the error that prevented certificate delivery. Report an
	// advance only if a real submission committed during this acquisition.
	second := generationFilePolicy(t)
	secondPolicy, err := os.ReadFile(second.policy)
	require.NoError(t, err)
	args := append(second.identityFlags(), "--generation", "--log-number=1", "--trust-state-config="+second.configuration, "--trust-state-anchor="+second.anchor)
	reader, err := openGenerationMTCReader(t.Context(), mtcOptionContext(t, retrieveMTCCommand(), args...), secondPolicy, 1<<20)
	require.NoError(t, err)
	captured, err := os.ReadFile(second.configuration)
	require.NoError(t, err)
	rejected := errors.New("invalid certificate")
	require.ErrorIs(t, reader.relativeResult(t.Context(), rejected), rejected)
	require.NotErrorIs(t, reader.relativeResult(t.Context(), rejected), truststate.ErrHeadAdvanced)
	secondProof := signedNextCheckpoint(t, second, secondPolicy)
	data, err := json.Marshal(secondProof)
	require.NoError(t, err)
	require.NoError(t, reader.view.SubmitCheckpoint(t.Context(), data))
	report := reader.relativeResult(t.Context(), rejected)
	require.ErrorIs(t, report, rejected)
	require.ErrorIs(t, report, truststate.ErrHeadAdvanced)
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	report = reader.relativeResult(canceled, context.Canceled)
	require.ErrorIs(t, report, context.Canceled)
	require.ErrorIs(t, report, truststate.ErrHeadAdvanced)
	require.NoError(t, reader.relativeResult(t.Context(), nil))
	// Exercise the delivery failure path, not merely the diagnostic helper.
	failedOutput := filepath.Join(t.TempDir(), "failed.pem")
	err = reader.writeRelative(t.Context(), nil, ca.MTCBundle{}, failedOutput)
	require.ErrorIs(t, err, truststate.ErrHeadAdvanced)
	require.ErrorContains(t, err, "empty MTC certificate")
	require.NoFileExists(t, failedOutput)
	require.NoError(t, reader.close())
	// Restore only the previous metadata to reproduce an interrupted pair.
	// Export reads the dominant anchor without completing either side.
	require.NoError(t, os.WriteFile(second.configuration, captured, 0600))
	beforeMismatch := second.snapshotFiles(t)
	reader.files, err = truststate.OpenGenerationFilesForUpdate(t.Context(), second.configuration, second.anchor, second.document.Instance, 1<<20, time.Second)
	require.NoError(t, err)
	_, err = reader.files.ReadGeneration(t.Context(), time.Now())
	require.ErrorIs(t, err, truststate.ErrGenerationIncomplete)
	require.ErrorIs(t, reader.relativeResult(t.Context(), rejected), truststate.ErrHeadAdvanced)
	require.NoError(t, reader.close())
	require.Equal(t, beforeMismatch, second.snapshotFiles(t))
}

func TestGenerationSourceSelection(t *testing.T) {
	f := generationFilePolicy(t)
	payload, err := os.ReadFile(f.policy)
	require.NoError(t, err)
	args := append(f.identityFlags(), "--generation", "--log-number=1", "--trust-state-config="+f.configuration, "--trust-state-anchor="+f.anchor)
	open := func(opts ...string) (*generationMTCReader, error) {
		return openGenerationMTCReader(t.Context(), mtcOptionContext(t, retrieveMTCCommand(), append(args, opts...)...), payload, 1<<20)
	}
	der, err := os.ReadFile(f.certificate)
	require.NoError(t, err)
	properties, err := transport.LandmarkPropertiesPEM(f.document.Instance.CAID, 1, 1)
	require.NoError(t, err)
	leaf := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	bundle := ca.MTCBundle{PEM: append(properties, leaf...)}
	deliver := func(reader *generationMTCReader) {
		t.Helper()
		path := filepath.Join(t.TempDir(), "relative.pem")
		require.NoError(t, reader.writeRelative(t.Context(), der, bundle, path))
		got, err := os.ReadFile(path)
		require.NoError(t, err)
		require.Equal(t, leaf, got)
	}
	reader, err := open("--representation=landmark-relative")
	require.NoError(t, err)
	require.Equal(t, "files", reader.source)
	require.Nil(t, reader.rpc)
	deliver(reader)
	require.NoError(t, reader.close())
	for _, source := range []string{"ldp-amendment-v2", "ldp-amendment-v3", "c2sp-public", "none", "", "Files"} {
		reader, err = open("--source=" + source)
		require.ErrorContains(t, err, "source is not approved by this generation")
		require.Nil(t, reader)
	}
	// Under continuity both representations require the selected private
	// source. Missing credentials must never silently select files.
	bounds := []string{"--source=c2sp-private", "--distribution-timeout=10s", "--max-checkpoint-age=1h", "--max-future-skew=1s", "--max-checkpoint-bytes=8192", "--max-landmark-bytes=8192", "--max-active-landmarks=8", "--max-tile-requests=10"}
	dir := t.TempDir()
	_, _, client, root, key := generationCLITLS(t)
	for name, b := range map[string][]byte{"client": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: client.Certificate[0]}), "root": root, "key": key} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), b, 0600))
	}
	for _, representation := range []string{"standalone", "landmark-relative"} {
		options := append(bounds, "--representation="+representation)
		reader, err = open(options...)
		require.ErrorContains(t, err, "read MTC distribution root")
		require.Nil(t, reader)
		reader, err = open(append(options, "--distribution-url=https://127.0.0.1",
			"--distribution-root="+filepath.Join(dir, "root"), "--distribution-client-cert="+filepath.Join(dir, "client"),
			"--distribution-client-key="+filepath.Join(dir, "key"))...)
		require.NoError(t, err)
		require.Equal(t, "c2sp-private", reader.source)
		require.NotNil(t, reader.rpc)
		require.NoError(t, reader.close())
	}
	reader, err = open("--representation=landmark-relative", "--source=files")
	require.NoError(t, err)
	deliver(reader)
	require.NoError(t, reader.close())
	before := f.snapshotFiles(t)
	f.document.PolicyVersion++
	f.document.Continuity.Sources = []string{"files"}
	applyFlags := f.writePolicy(t)
	flags := append(applyFlags[:len(applyFlags)-1:len(applyFlags)-1], "--preview")
	out, err := runGenerationCLI(t, bootstrapMTCTrustCommand(), append(flags, f.policy, f.configuration, f.anchor)...)
	require.NoError(t, err)
	require.Contains(t, string(out), "Current generation=1")
	require.Contains(t, string(out), "c2sp-private=checkpoint+subtree-proof")
	require.Contains(t, string(out), "Preview generation=2")
	require.Contains(t, string(out), "Changed fields: Continuity, PolicyVersion")
	require.Contains(t, string(out), "key-sha256=")
	require.Contains(t, string(out), "quorum=1")
	require.Contains(t, string(out), "revocation=not-required")
	require.Equal(t, before, f.snapshotFiles(t))
	// Reusing the prior approval after adding a source must fail before any
	// trust is installed, even when the target version did not change.
	f.document.Continuity.Sources = append(f.document.Continuity.Sources, "c2sp-private")
	f.writePolicy(t)
	_, err = runGenerationCLI(t, bootstrapMTCTrustCommand(), append(applyFlags, f.policy, f.configuration, f.anchor)...)
	require.ErrorContains(t, err, "independent value")
	require.Equal(t, before, f.snapshotFiles(t))
	_, err = runGenerationCLI(t, retrieveMTCCommand(), "--source=files", "--root=tls.pem", "--trust-policy=reader.json", "directory", "account", "key", "order", "leaf")
	require.ErrorContains(t, err, "requires --generation")
}

func TestGenerationStaleOutput(t *testing.T) {
	f := generationFilePolicy(t)
	state, err := truststate.OpenGenerationFilesForUpdate(t.Context(), f.configuration, f.anchor, f.document.Instance, 1<<20, time.Second)
	require.NoError(t, err)
	defer func() { require.NoError(t, state.Close()) }()
	view, err := state.OpenVerifier(t.Context(), 1, nil, time.Now())
	require.NoError(t, err)
	trust, err := view.CurrentPolicy(t.Context(), time.Now())
	require.NoError(t, err)
	der, err := os.ReadFile(f.certificate)
	require.NoError(t, err)
	_, _, err = view.VerifyLandmarkRelative(t.Context(), der, time.Now())
	require.NoError(t, err)
	identity, err := f.document.Instance.Identity()
	require.NoError(t, err)
	oldPolicy, err := os.ReadFile(f.policy)
	require.NoError(t, err)
	liveProof, err := json.Marshal(truststate.GenerationLiveEvidenceV1{
		FormatVersion: 1, Instance: identity, PolicyVersion: 1, Digest: sha256.Sum256(oldPolicy),
		Source: "c2sp-private", Landmark: f.document.Logs[0].Retained[0], Log: f.proof,
	})
	require.NoError(t, err)
	live, err := view.AcquireSubtree(t.Context(), liveProof, time.Hour, time.Minute, time.Now())
	require.NoError(t, err)
	require.NoError(t, live.Current(t.Context(), time.Now()))
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	reader := generationMTCReader{view: view, trust: trust.Certificate}
	for _, invalid := range []struct {
		input  transport.GenerationLDPResult
		der    []byte
		reason string
	}{
		{transport.GenerationLDPResult{Subtrees: live}, der, "LDP returned no verified certificate"},
		{transport.GenerationLDPResult{Certificate: cert, Subtrees: live}, der[1:], "LDP verified a different certificate"},
		{transport.GenerationLDPResult{Certificate: &x509.Certificate{}, Subtrees: live}, nil, "empty landmark-relative certificate"},
		{transport.GenerationLDPResult{Certificate: cert}, der, "CLI policy requires active LDP subtrees for delivery"},
	} {
		refused := filepath.Join(t.TempDir(), "refused.pem")
		require.ErrorContains(t, reader.writeLDPResult(t.Context(), invalid.input, der, invalid.der, refused), invalid.reason)
		require.NoFileExists(t, refused)
	}
	f.document.PolicyVersion++
	f.writePolicy(t)
	payload, err := os.ReadFile(f.policy)
	require.NoError(t, err)
	evidence, err := os.ReadFile(f.evidence)
	require.NoError(t, err)
	approval := truststate.TrustTransitionApproval{PolicyVersion: f.document.PolicyVersion, Digest: sha256.Sum256(payload), Validation: f.document.Validation}
	prepared, err := state.PrepareLocalGeneration(t.Context(), payload, approval, evidence, time.Now())
	require.NoError(t, err)
	_, err = state.ApplyGeneration(t.Context(), prepared, time.Now())
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "stale.pem")
	require.ErrorIs(t, reader.writeValidatedCertificate(t.Context(), der, path, nil), truststate.ErrGenerationChanged)
	require.NoFileExists(t, path)
	require.ErrorIs(t, reader.writeValidatedCertificate(t.Context(), der, path, live), truststate.ErrGenerationChanged)
	require.NoFileExists(t, path)

	// A short-lived proof expires while the policy remains current.
	now := time.Now()
	validView, err := state.OpenVerifier(t.Context(), 1, nil, now)
	require.NoError(t, err)
	brief := f.document.Logs[0].Retained[0]
	brief.ExpiresAt = now.Add(3 * time.Second).Unix()
	proof, err := json.Marshal(truststate.GenerationLiveEvidenceV1{
		FormatVersion: 1, Instance: identity, PolicyVersion: f.document.PolicyVersion, Digest: approval.Digest,
		Source: "c2sp-private", Landmark: brief, Log: f.proof,
	})
	require.NoError(t, err)
	short, err := validView.AcquireSubtree(t.Context(), proof, time.Hour, time.Minute, now)
	require.NoError(t, err)
	reader.view = validView
	time.Sleep(time.Until(time.Unix(brief.ExpiresAt, 0)))
	require.NoError(t, validView.Current(t.Context(), time.Now()))
	require.ErrorIs(t, reader.writeValidatedCertificate(t.Context(), der, path, short), truststate.ErrValidationExpired)
	require.NoFileExists(t, path)
}

func signedNextCheckpoint(t *testing.T, f generationCLIFixture, policy []byte) truststate.GenerationLiveEvidenceV1 {
	t.Helper()
	next := merkle.LeafHash([]byte("second entry"))
	proof := signedCheckpointAt(t, f, policy, merkle.NodeHash(f.proof.Root, next))
	proof.Log.PreviousConsistency = []merkle.Hash{next}
	return proof
}

func signedCheckpointAt(t *testing.T, f generationCLIFixture, policy []byte, root merkle.Hash) truststate.GenerationLiveEvidenceV1 {
	t.Helper()
	origin, err := mtccert.LogOrigin(f.document.Instance.CAID, 1)
	require.NoError(t, err)
	signed, err := f.signer.Sign(origin, uint64(time.Now().Unix()), 0, 2, root)
	require.NoError(t, err)
	note, err := cosign.NoteText(origin, 2, root)
	require.NoError(t, err)
	line, err := f.signer.NoteLine(signed)
	require.NoError(t, err)
	id, err := f.document.Instance.Identity()
	require.NoError(t, err)
	proof := truststate.GenerationLiveEvidenceV1{FormatVersion: 1, Instance: id, PolicyVersion: 1, Digest: sha256.Sum256(policy), Source: "files",
		Log: truststate.GenerationLogEvidence{Number: 1, Size: 2, Root: root,
			Cosigners: []truststate.GenerationCheckpointEvidence{{ID: f.document.Instance.CAID, Note: append(append(note, '\n'), line...)}}}}
	return proof
}

func TestGenerationPolicyComparison(t *testing.T) {
	t.Run("independent-conflict-permission", func(t *testing.T) {
		f := newGenerationCLIFixture(t)
		policy := &truststate.ContinuityPolicy{AllowOlderCertificate: true}
		f.document.Continuity = policy
		require.Contains(t, generationPermissions(f.document), "older-certificate=true conflict-certificate=false")
		policy.AllowConflictCertificate = new(false)
		raw, err := json.Marshal(policy)
		require.NoError(t, err)
		require.Contains(t, string(raw), `"allowConflictCertificate":false`)
		policy.AllowOlderCertificate = false
		policy.AllowConflictCertificate = new(true)
		require.Contains(t, generationPermissions(f.document), "older-certificate=false conflict-certificate=true")
	})
	f := newGenerationCLIFixture(t)
	flags := f.writePolicy(t)
	preview := func(o ...string) ([]byte, error) {
		return runGenerationCLI(t, bootstrapMTCTrustCommand(), append(o, f.policy, f.configuration, f.anchor)...)
	}
	_, err := preview(flags[4], flags[5], "--preview")
	require.ErrorContains(t, err, "requires --generation")
	opts := append(flags[:len(flags)-1:len(flags)-1], "--preview")
	_, err = preview(opts...)
	require.Error(t, err)
	require.NoFileExists(t, f.configuration)
	require.NoFileExists(t, f.anchor)
	_, err = preview(flags...)
	require.NoError(t, err)
	before := f.snapshotFiles(t)
	out, err := preview(opts...)
	require.NoError(t, err)
	require.Contains(t, string(out), "Changed fields: none\n")
	require.Contains(t, string(out), "quorum=1")
	require.Equal(t, before, f.snapshotFiles(t))
	_, err = preview(append(opts, "--generation-evidence="+f.evidence)...)
	require.ErrorContains(t, err, "policy comparison")
	// A profile without explicit continuity grants no checkpoint authority.
	_, err = runGenerationCLI(t, mtcTrustCheckpointCommand(), append(f.identityFlags(), "--preview", "--log-number=1",
		"unread-packet", f.configuration, f.anchor)...)
	require.ErrorContains(t, err, "not approved")
	require.Equal(t, before, f.snapshotFiles(t))

	// Compare the public output for isolated changes without installing
	// those examples. Any raw endpoint or key material is a disclosure.
	_, _, _, rootPEM, _ := generationCLITLS(t)
	root, _ := pem.Decode(rootPEM)
	require.NotNil(t, root)
	for _, entry := range []struct {
		field  string
		update func(d *truststate.TrustGenerationV1)
	}{
		{"Cosigners", func(d *truststate.TrustGenerationV1) {
			d.Cosigners = append([]truststate.GenerationCosigner(nil), d.Cosigners...)
			d.Cosigners[0].Public = newGenerationCLIFixture(t).document.Instance.CAPublic
		}},
		{"Revocation", func(d *truststate.TrustGenerationV1) { d.Revocation = "crl" }},
		{"Mode", func(d *truststate.TrustGenerationV1) { d.Mode = mtccert.TrustPKIX }},
		{"LDP", func(d *truststate.TrustGenerationV1) {
			d.LDP = &ldp.RetrievalPolicy{AllowedBaseURIs: []string{"https://ldp.example.test/"}}
		}},
		{"Public", func(d *truststate.TrustGenerationV1) {
			d.Public = &truststate.GenerationPublicTransport{CAPrefixURL: "https://ca.example.test/", TransportRootsDER: [][]byte{root.Bytes}}
		}},
	} {
		next := f.document
		entry.update(&next)
		curr, err := json.Marshal(f.document)
		require.NoError(t, err)
		wire, err := json.Marshal(next)
		require.NoError(t, err)
		ctx := mtcOptionContext(t, bootstrapMTCTrustCommand())
		var report bytes.Buffer
		ctx.App.Writer = &report
		require.NoError(t, previewGeneration(ctx, truststate.GenerationSnapshot{Document: f.document, Digest: sha256.Sum256(curr)}, next, sha256.Sum256(wire)))
		require.Contains(t, report.String(), "Changed fields: "+entry.field+"\n")
		require.NotContains(t, report.String(), "https://")
		require.NotContains(t, report.String(), "example.test")
		require.NotContains(t, report.String(), string(root.Bytes))
		require.NotContains(t, report.String(), string(rootPEM))
		require.NotContains(t, report.String(), base64.StdEncoding.EncodeToString(root.Bytes))
		require.NotContains(t, report.String(), hex.EncodeToString(root.Bytes))
		for _, key := range [][]byte{next.Cosigners[0].Public, f.document.Cosigners[0].Public} {
			require.NotContains(t, report.String(), base64.StdEncoding.EncodeToString(key))
			require.NotContains(t, report.String(), hex.EncodeToString(key))
			fp := sha256.Sum256(key)
			require.Contains(t, report.String(), hex.EncodeToString(fp[:]))
		}
	}
	// Roll back only the public document. Inspection cannot complete an
	// already anchored generation or initialize a missing counterpart.
	config, err := os.ReadFile(f.configuration)
	require.NoError(t, err)
	f.document.PolicyVersion++
	flags = f.writePolicy(t)
	_, err = preview(flags...)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(f.configuration, config, 0600))
	before = f.snapshotFiles(t)
	opts = append(flags[:len(flags)-1:len(flags)-1], "--preview")
	_, err = preview(opts...)
	require.ErrorIs(t, err, truststate.ErrGenerationIncomplete)
	require.Equal(t, before, f.snapshotFiles(t))
	require.NoError(t, os.Remove(f.configuration))
	_, err = preview(opts...)
	require.Error(t, err)
	require.NoFileExists(t, f.configuration)
	anchor, err := os.ReadFile(f.anchor)
	require.NoError(t, err)
	require.Equal(t, before[1], sha256.Sum256(anchor))
}

func (f generationCLIFixture) openRelativeSource(t *testing.T, source string, opts ...string) (*generationMTCReader, error) {
	t.Helper()
	args := append(f.identityFlags(), "--generation", "--representation=landmark-relative", "--log-number=1",
		"--trust-state-config="+f.configuration, "--trust-state-anchor="+f.anchor, "--source="+source)
	policy, err := os.ReadFile(f.policy)
	require.NoError(t, err)
	return openGenerationMTCReader(t.Context(), mtcOptionContext(t, retrieveMTCCommand(), append(args, opts...)...), policy, 1<<20)
}

func (f generationCLIFixture) rejectedRelative(t *testing.T, r *generationMTCReader) error {
	t.Helper()
	der, err := os.ReadFile(f.certificate)
	require.NoError(t, err)
	properties, err := transport.LandmarkPropertiesPEM(f.document.Instance.CAID, 1, 1)
	require.NoError(t, err)
	leaf := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	path := filepath.Join(t.TempDir(), "rejected.pem")
	err = r.writeRelative(t.Context(), der, ca.MTCBundle{PEM: append(properties, leaf...)}, path)
	require.Error(t, err)
	require.NoFileExists(t, path)
	require.NoError(t, r.close())
	return err
}

func TestGenerationSourceControls(t *testing.T) {
	f := newGenerationCLIFixture(t)
	f.document.Continuity = &truststate.ContinuityPolicy{
		Sources: []string{"files", "ldp-amendment-v3", "c2sp-private"}, AllowBootstrap: true, MaxAgeSeconds: 300,
	}
	f.document.LDP = &ldp.RetrievalPolicy{
		ExperimentalOID: "1.3.6.1.4.1.64829.2.99", AllowedBaseURIs: []string{"https://ldp.example.test/1/ldp"},
		AllowedCIDRs: []string{"192.0.2.0/24"}, MaxURIBytes: 2048, MaxResponseBytes: 1 << 20, MaxLandmarkBytes: 1 << 16,
		MaxActiveLandmarks: 256, MaxProofs: 4, MaxHashesPerProof: 96, MaxSignatures: 2, TimeoutSeconds: 30, MaxCheckpointAgeSeconds: 3600,
	}
	_, err := runGenerationCLI(t, bootstrapMTCTrustCommand(), append(f.writePolicy(t), f.policy, f.configuration, f.anchor)...)
	require.NoError(t, err)
	before := f.snapshotFiles(t)
	reader, err := f.openRelativeSource(t, "ldp-amendment-v3")
	require.NoError(t, err)
	// The certificate works through files, but lacks the LDP extension.
	require.ErrorIs(t, f.rejectedRelative(t, reader), ldp.ErrEncoding)
	require.Equal(t, before, f.snapshotFiles(t))
	dir := t.TempDir()
	_, _, client, root, key := generationCLITLS(t)
	for name, b := range map[string][]byte{"client": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: client.Certificate[0]}), "root": root, "key": key} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), b, 0600))
	}
	// Keep the port reserved without accepting connections, so TLS times out and no process can take its place.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	url := "https://" + listener.Addr().String()
	t.Cleanup(func() { require.NoError(t, listener.Close()) })
	reader, err = f.openRelativeSource(t, "c2sp-private", "--distribution-timeout=1s", "--max-checkpoint-age=1h", "--max-future-skew=1s",
		"--max-checkpoint-bytes=8192", "--max-landmark-bytes=8192", "--max-active-landmarks=8", "--max-tile-requests=10",
		"--distribution-root="+filepath.Join(dir, "root"), "--distribution-client-cert="+filepath.Join(dir, "client"),
		"--distribution-client-key="+filepath.Join(dir, "key"), "--distribution-url="+url)
	require.NoError(t, err)
	require.NotNil(t, reader.rpc)
	require.ErrorIs(t, f.rejectedRelative(t, reader), context.DeadlineExceeded)
	require.Equal(t, before, f.snapshotFiles(t))
	// After an unavailable remote source the operator can independently
	// request another approved one. The failed request did not do so.
	local, err := f.openRelativeSource(t, "files")
	require.NoError(t, err)
	der, err := os.ReadFile(f.certificate)
	require.NoError(t, err)
	properties, err := transport.LandmarkPropertiesPEM(f.document.Instance.CAID, 1, 1)
	require.NoError(t, err)
	bundle := ca.MTCBundle{PEM: append(properties, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)}
	require.NoError(t, local.writeRelative(t.Context(), der, bundle, filepath.Join(t.TempDir(), "accepted.pem")))
	require.NoError(t, local.close())
	f.document.PolicyVersion++
	f.document.Logs = nil
	f.document.Distribution = "c2sp-private"
	f.document.Continuity.Sources = []string{"c2sp-private", "ldp-amendment-v3"}
	withoutEvidence := f.writePolicy(t)
	_, err = runGenerationCLI(t, bootstrapMTCTrustCommand(), append(withoutEvidence[:len(withoutEvidence)-1], f.policy, f.configuration, f.anchor)...)
	require.NoError(t, err)
	before = f.snapshotFiles(t)
	_, err = f.openRelativeSource(t, "files")
	require.ErrorContains(t, err, "source is not approved")
	_, err = runGenerationCLI(t, mtcTrustCheckpointCommand(), append(f.identityFlags(), "--apply", "--log-number=1", "absent-packet", f.configuration, f.anchor)...)
	require.ErrorContains(t, err, "checkpoint submission from files is not approved")
	require.Equal(t, before, f.snapshotFiles(t))
}

func TestGenerationPublicSourceAndCRL(t *testing.T) {
	f := newGenerationCLIFixture(t)
	now := time.Now().UTC().Truncate(time.Second)
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	root := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(2 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true}
	rootDER, err := x509.CreateCertificate(rand.Reader, root, root, pub, key)
	require.NoError(t, err)
	issuerName, err := mtccert.IssuerName(f.document.Instance.CAID)
	require.NoError(t, err)
	capability, err := mtccert.EncodeMTCACapability(1, 4)
	require.NoError(t, err)
	// Reserve the port until teardown. No process can answer either TLS handshake.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	url := "https://" + listener.Addr().String()
	t.Cleanup(func() { require.NoError(t, listener.Close()) })
	prefix, err := transport.EncodeC2SPPrefixURLs([]string{url + "/ca"})
	require.NoError(t, err)
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(2), RawSubject: issuerName, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		SubjectKeyId: f.document.Instance.CAID, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, BasicConstraintsValid: true, IsCA: true,
		ExtraExtensions: []pkix.Extension{
			{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 38}, Critical: true, Value: capability},
			{Id: transport.C2SPPrefixURLObjectID(), Value: prefix},
		},
	}, root, f.key.Public(), key)
	require.NoError(t, err)
	issuer, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	crl, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(1), ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(30 * time.Minute),
	}, issuer, f.key)
	require.NoError(t, err)
	crlFile := filepath.Join(t.TempDir(), "current.crl")
	require.NoError(t, os.WriteFile(crlFile, crl, 0600))
	f.document.Mode, f.document.CACertificateDER, f.document.RootsDER = mtccert.TrustPKIX, der, [][]byte{rootDER}
	f.document.MaxChainCertificates, f.document.MaxChainBytes, f.document.MaxNameWork, f.document.MaxPolicyWork = 3, 1<<20, 10000, 10000
	f.document.Revocation, f.document.MaxCRLBytes, f.document.MaxCRLEntries = "crl", 1<<20, 32
	f.document.Continuity = &truststate.ContinuityPolicy{Sources: []string{"files"}, AllowBootstrap: true, MaxAgeSeconds: 3600}
	apply := func(f generationCLIFixture) []byte {
		t.Helper()
		args := f.writePolicy(t)
		if len(f.document.Logs) == 0 {
			args = args[:len(args)-1]
		}
		_, err := runGenerationCLI(t, bootstrapMTCTrustCommand(), append(args, f.policy, f.configuration, f.anchor)...)
		require.NoError(t, err)
		payload, err := os.ReadFile(f.policy)
		require.NoError(t, err)
		return payload
	}
	payload := apply(f)
	beforeMissing := f.snapshotFiles(t)
	output, err := runGenerationCLI(t, mtcTrustAnchorsCommand(), append(f.identityFlags(), "--log-number=1", f.configuration, f.anchor)...)
	require.ErrorContains(t, err, "--crl-file is required by the current generation")
	require.Empty(t, output)
	require.Equal(t, beforeMissing, f.snapshotFiles(t))
	output, err = runGenerationCLI(t, verifyMTCCommand(), append(f.identityFlags(), "--generation", "--log-number=1",
		"--representation=standalone", "--trust-policy="+f.policy, "--trust-state-config="+f.configuration,
		"--trust-state-anchor="+f.anchor, f.certificate)...)
	require.ErrorContains(t, err, "--crl-file is required by the current generation")
	require.Empty(t, output)
	require.Equal(t, beforeMissing, f.snapshotFiles(t))
	missing, err := f.openRelativeSource(t, "files")
	require.ErrorContains(t, err, "--crl-file is required by the current generation")
	require.Nil(t, missing)
	require.Equal(t, beforeMissing, f.snapshotFiles(t))
	view, err := f.openRelativeSource(t, "files", "--crl-file="+crlFile)
	require.NoError(t, err)
	require.NoError(t, view.close())
	wire, err := json.Marshal(signedNextCheckpoint(t, f, payload))
	require.NoError(t, err)
	packet := filepath.Join(t.TempDir(), "private-packet")
	require.NoError(t, os.WriteFile(packet, wire, 0600))
	before := f.snapshotFiles(t)
	submit := func(extra ...string) ([]byte, error) {
		args := append(f.identityFlags(), "--log-number=1")
		args = append(args, extra...)
		return runGenerationCLI(t, mtcTrustCheckpointCommand(), append(args, packet, f.configuration, f.anchor)...)
	}
	out, err := submit("--preview")
	require.ErrorContains(t, err, "--crl-file is required by the current generation")
	require.Empty(t, out)
	out, err = submit("--preview", "--crl-file="+crlFile)
	require.NoError(t, err)
	require.Equal(t, "MTC checkpoint preview validated. No write.\n", string(out))
	require.Equal(t, before, f.snapshotFiles(t))
	out, err = submit("--apply", "--crl-file="+crlFile)
	require.NoError(t, err)
	require.Equal(t, "MTC checkpoint accepted. Head advanced.\n", string(out))

	f.document.PolicyVersion++
	f.document.Logs = nil
	other := newGenerationCLIFixture(t)
	f.document.Cosigners = append(f.document.Cosigners, truststate.GenerationCosigner{
		ID: []byte{0x81, 0xfd, 0x59, 2}, Role: "mirror", Algorithm: "ML-DSA-44", Public: other.document.Instance.CAPublic, Required: true,
	})
	f.document.MinimumValid = 2
	f.document.Continuity.Sources = []string{"files", "c2sp-public"}
	f.document.Public = &truststate.GenerationPublicTransport{CAPrefixURL: url + "/ca", MirrorPrefixURL: url + "/mirror",
		CRLURL: url + "/status/current.crl", TransportRootsDER: [][]byte{rootDER}}
	apply(f)
	before = f.snapshotFiles(t)
	args := []string{"--distribution-timeout=1s", "--max-checkpoint-age=1h", "--max-future-skew=1s", "--max-checkpoint-bytes=65536",
		"--max-landmark-bytes=8192", "--max-active-landmarks=8", "--max-tile-requests=20", "--max-entry-bundle-bytes=1048576"}
	_, err = f.openRelativeSource(t, "c2sp-public", append(args, "--crl-file="+crlFile)...)
	require.ErrorContains(t, err, "generation's CRL URL")
	_, err = f.openRelativeSource(t, "c2sp-public", args...)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Equal(t, before, f.snapshotFiles(t))
}
