// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/ratest"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/stretchr/testify/require"
)

func TestMTCFamilyMirrorCLI(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CA_BIN")
	if binary == "" {
		t.Skip("requires the real CA binary")
	}
	x := newMTCFamilyRuntimeFixture(t, "bbolt")
	cfg := mtcCATestConfig(t, t.TempDir())
	cfg.MTC, cfg.DB, cfg.AuthorityConfig = x.cfg.MTC, x.cfg.DB, x.cfg.AuthorityConfig
	cfg.MTC.Public, cfg.MTC.LDP = nil, nil
	x.cfg = cfg
	require.NoError(t, cfg.Validate())
	public, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	spki, err := x509.MarshalPKIXPublicKey(public)
	require.NoError(t, err)
	now := time.Now().UTC().Truncate(time.Second)
	template := &x509.Certificate{
		NotBefore: now.Add(-time.Minute),
		NotAfter:  now.Add(time.Hour),
		DNSNames:  []string{"example.test"},
		KeyUsage:  x509.KeyUsageDigitalSignature,
	}
	var originalDER, originalNote [2][]byte
	var currentHead checkpoint.State
	for number := uint16(1); number <= 2; number++ {
		opened, selected, err := x.selector.current(t.Context())
		require.NoError(t, err)
		_, err = opened.Issuer.SubmitContext(t.Context(), [32]byte{byte(number)}, template, spki)
		require.NoError(t, err)
		_, err = opened.Worker.Step(t.Context())
		require.NoError(t, err)
		originalDER[number-1], err = opened.Issuer.Complete(t.Context(), [32]byte{byte(number)}, now)
		require.NoError(t, err)
		var found bool
		currentHead, originalNote[number-1], found, err = opened.Journal.PublishedCheckpoint()
		require.NoError(t, err)
		require.True(t, found)
		if number == 1 {
			trust := selected.Runtime.Trust
			_, err = x.selector.family.Rotate(t.Context(), number, x.views,
				trust.CAPublic, trust.MirrorID, trust.MirrorPublic)
			require.NoError(t, err)
		}
		require.NoError(t, opened.Close())
	}
	x.stopGuard()
	x.stopMirror()
	require.NoError(t, x.viewOwner.Shutdown())
	require.NoError(t, x.owner.Shutdown())
	dir := ratest.Directory(t)
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	service := x.mirrorConfiguration
	service.MirrorID = []byte{9}
	service.MirrorPublic = key.Public().(*mldsa.PublicKey).Bytes()
	service.MirrorSigningKey = filepath.Join(dir, "replacement-key.pem")
	encoded, err := pemutil.Serialize(key, pemutil.WithPassword([]byte("password")))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(service.MirrorSigningKey, pem.EncodeToMemory(encoded), 0600))
	servicePath := filepath.Join(dir, "mirror.json")
	wire, err := json.Marshal(service)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(servicePath, wire, 0600))
	oldPath, newPath := filepath.Join(dir, "old-ca.json"), filepath.Join(dir, "new-ca.json")
	require.NoError(t, cfg.Save(oldPath))
	next := copyMTCMirrorConfig(cfg)
	next.MTC.MirrorID, next.MTC.MirrorPublic = service.MirrorID, service.MirrorPublic
	require.NoError(t, next.Save(newPath))
	passwordPath := filepath.Join(dir, "password.txt")
	require.NoError(t, os.WriteFile(passwordPath, []byte("password"), 0600))
	note := mtcMirrorCommandOutput(t, binary, "mtc", "prepare-mirror", oldPath, servicePath, passwordPath)
	require.NotEmpty(t, note)
	require.NoError(t, verifyMTCMirrorChangeNote(next.MTC, currentHead, note))
	require.Error(t, verifyMTCMirrorChangeNote(cfg.MTC, currentHead, note))
	// Observation must not load the private key or create another signature.
	require.NoError(t, os.Rename(service.MirrorSigningKey, service.MirrorSigningKey+".unused"))
	observed := mtcMirrorCommandOutput(t, binary, "mtc", "read-mirror-checkpoint", servicePath)
	require.Equal(t, note, observed)
	notePath := filepath.Join(dir, "checkpoint.note")
	require.NoError(t, os.WriteFile(notePath, originalNote[1], 0600))
	wrong := exec.CommandContext(t.Context(), binary, "mtc", "change-mirror", oldPath, newPath, notePath)
	require.Error(t, wrong.Run(), "old cosignature cannot authorize a new mirror")
	require.NoError(t, os.WriteFile(notePath, note, 0600))
	output := mtcMirrorCommandOutput(t, binary, "mtc", "change-mirror", oldPath, newPath, notePath)
	var changed MTCMirrorChange
	require.NoError(t, json.Unmarshal(output, &changed))
	require.Equal(t, currentHead, changed.Head)
	require.Equal(t, currentHead.Origin, changed.Journal.Origin)
	require.Equal(t, service.MirrorID, changed.MirrorID)
	replay := exec.CommandContext(t.Context(), binary, "mtc", "change-mirror", oldPath, newPath, notePath)
	require.Error(t, replay.Run(), "obsolete configuration cannot apply the change twice")
	x.cfg = next
	x.options.Runtime.Trust.MirrorID = next.MTC.MirrorID
	x.options.Runtime.Trust.MirrorPublic = key.Public().(*mldsa.PublicKey)
	x.reopen(t)
	_, current, err := x.selector.family.Current(t.Context())
	require.NoError(t, err)
	require.Equal(t, uint16(2), current, "mirror replacement must not rotate the journal")
	for number := uint16(1); number <= 2; number++ {
		opened, selected, err := x.selector.forNumber(t.Context(), number)
		require.NoError(t, err)
		der, err := opened.Issuer.Complete(t.Context(), [32]byte{byte(number)}, now)
		require.NoError(t, err)
		require.Equal(t, originalDER[number-1], der)
		_, saved, found, err := opened.Journal.PublishedCheckpoint()
		require.NoError(t, err)
		require.True(t, found)
		if number == 1 {
			require.Equal(t, originalNote[0], saved)
			trust := selected.Runtime.Trust
			trust.Now = now
			_, err = certificate.VerifyStandalone(der, trust)
			require.NoError(t, err)
		} else {
			require.Equal(t, note, saved)
			trust := selected.Runtime.Trust
			trust.Now = now
			_, err = certificate.VerifyStandalone(der, trust)
			require.Error(t, err, "historical retrieval must not broaden the current client policy")
		}
		require.NoError(t, opened.Close())
	}
}
