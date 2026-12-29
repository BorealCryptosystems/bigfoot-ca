// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/stretchr/testify/require"
)

func TestMTCFamilyMirrorPreparation(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			x := newMTCFamilyRuntimeFixture(t, driver)
			cfg := mtcCATestConfig(t, t.TempDir())
			cfg.MTC, cfg.DB, cfg.AuthorityConfig = x.cfg.MTC, x.cfg.DB, x.cfg.AuthorityConfig
			x.cfg = cfg
			x.cfg.MTC.Public, x.cfg.MTC.LDP = nil, nil
			require.NoError(t, x.cfg.Validate())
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
			first, firstOptions, err := x.selector.current(t.Context())
			require.NoError(t, err)
			_, err = first.Issuer.SubmitContext(t.Context(), [32]byte{1}, template, spki)
			require.NoError(t, err)
			_, err = first.Worker.Step(t.Context())
			require.NoError(t, err)
			_, err = x.selector.family.Rotate(t.Context(), 1, x.views,
				firstOptions.Runtime.Trust.CAPublic, firstOptions.Runtime.Trust.MirrorID, firstOptions.Runtime.Trust.MirrorPublic)
			require.NoError(t, err)
			require.NoError(t, first.Close())
			current, _, err := x.selector.current(t.Context())
			require.NoError(t, err)
			_, err = current.Issuer.SubmitContext(t.Context(), [32]byte{2}, template, spki)
			require.NoError(t, err)
			_, err = current.Worker.Step(t.Context())
			require.NoError(t, err)
			originalDER, err := current.Issuer.Complete(t.Context(), [32]byte{2}, now)
			require.NoError(t, err)
			journal, err := x.selector.family.Journal(t.Context(), 2, 65535, 65535)
			require.NoError(t, err)
			head, oldNote, found, err := journal.PublishedCheckpoint()
			require.NoError(t, err)
			require.True(t, found)
			promoted := ledger.LocalPublicRecord{CheckedSize: head.Size, CheckedRoot: head.Root, Note: oldNote}
			require.NoError(t, journal.StoreLocalPublicRecord(t.Context(), nil, promoted))
			landmarkOptions := ledger.FamilyLandmarkOptions{Cadence: time.Second, MaxLifetime: time.Hour, MaxScanEntries: 1, MaxActive: 4}
			_, err = x.selector.family.AllocateLandmark(t.Context(), now, landmarkOptions, certificate.EntryExpiry)
			require.NoError(t, err)
			_, err = x.selector.family.AllocateLandmark(t.Context(), now.Add(time.Second), landmarkOptions, certificate.EntryExpiry)
			require.NoError(t, err)
			originalRelative, err := current.Issuer.StoredLandmarkRelative(t.Context(), [32]byte{2}, now.Add(time.Second))
			require.NoError(t, err)
			require.NoError(t, current.Close())
			closeCA := func() {
				require.NoError(t, x.viewOwner.Shutdown())
				require.NoError(t, x.owner.Shutdown())
			}
			closeCA()
			service := x.mirrorConfiguration
			key, err := mldsa.GenerateKey(mldsa.MLDSA44())
			require.NoError(t, err)
			service.MirrorID = []byte{9}
			service.MirrorPublic = key.Public().(*mldsa.PublicKey).Bytes()
			service.MirrorSigningKey = filepath.Join(t.TempDir(), "replacement.pem")
			wire, err := json.Marshal(service)
			require.NoError(t, err)
			_, err = PrepareMTCMirrorChange(t.Context(), x.cfg, wire, []byte("password"))
			require.ErrorIs(t, err, ledger.ErrIncompleteCompletion,
				"closed completions must be checked before loading the missing key")
			_, err = os.Stat(service.MirrorSigningKey)
			require.ErrorIs(t, err, os.ErrNotExist)
			x.reopen(t)
			first, oldOptions, err := x.selector.forNumber(t.Context(), 1)
			require.NoError(t, err)
			der, err := first.Issuer.Complete(t.Context(), [32]byte{1}, now)
			require.NoError(t, err)
			trust := oldOptions.Runtime.Trust
			trust.Now = now
			_, err = certificate.VerifyStandalone(der, trust)
			require.NoError(t, err)
			require.NoError(t, first.Close())
			x.stopGuard()
			x.stopMirror()
			closeCA()
			encoded, err := pemutil.Serialize(key, pemutil.WithPassword([]byte("password")))
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(service.MirrorSigningKey, pem.EncodeToMemory(encoded), 0600))
			bad := service
			bad.LastLogNumber++
			badWire, err := json.Marshal(bad)
			require.NoError(t, err)
			_, err = PrepareMTCMirrorChange(t.Context(), x.cfg, badWire, []byte("password"))
			require.ErrorContains(t, err, "family range")
			guardCalls, mirrorCalls := x.guardCalls.Load(), x.mirrorCalls.Load()
			note, err := PrepareMTCMirrorChange(t.Context(), x.cfg, wire, []byte("password"))
			require.NoError(t, err)
			require.NotEmpty(t, note)
			next := copyMTCMirrorConfig(x.cfg)
			next.MTC.MirrorID, next.MTC.MirrorPublic = service.MirrorID, service.MirrorPublic
			require.NoError(t, verifyMTCMirrorChangeNote(next.MTC, head, note))
			require.Error(t, verifyMTCMirrorChangeNote(x.cfg.MTC, head, note))
			require.NoError(t, os.Remove(service.MirrorSigningKey))
			observed, err := ReadPreparedMTCMirrorCheckpoint(t.Context(), wire)
			require.NoError(t, err)
			require.Equal(t, note, observed, "observation needs no private key or repeat signature")
			require.Equal(t, guardCalls, x.guardCalls.Load())
			require.Equal(t, mirrorCalls, x.mirrorCalls.Load())
			owner, err := openRoleStore(x.cfg.DB, false)
			require.NoError(t, err)
			require.NoError(t, ensureAuthorityRole(owner, x.cfg, &options{}), "preparation cannot install the new CA role")
			oldFamily, err := openConfiguredMTCFamily(t.Context(), owner, x.cfg.MTC)
			require.NoError(t, err)
			oldJournal, err := oldFamily.Journal(t.Context(), 2, 65535, 65535)
			require.NoError(t, err)
			validRecord, oldToken, err := oldJournal.LocalPublicRecord(t.Context())
			require.NoError(t, err)
			corrupted := validRecord
			corrupted.Note = []byte("untrusted public note")
			require.NoError(t, oldJournal.StoreLocalPublicRecord(t.Context(), oldToken, corrupted))
			require.NoError(t, owner.Shutdown())
			_, err = ChangeMTCMirror(t.Context(), x.cfg, next, note)
			require.Error(t, err, "a corrupt promoted note cannot be silently discarded")
			owner, err = openRoleStore(x.cfg.DB, false)
			require.NoError(t, err)
			require.NoError(t, ensureAuthorityRole(owner, x.cfg, &options{}))
			oldFamily, err = openConfiguredMTCFamily(t.Context(), owner, x.cfg.MTC)
			require.NoError(t, err)
			oldJournal, err = oldFamily.Journal(t.Context(), 2, 65535, 65535)
			require.NoError(t, err)
			_, corruptToken, err := oldJournal.LocalPublicRecord(t.Context())
			require.NoError(t, err)
			require.NoError(t, oldJournal.StoreLocalPublicRecord(t.Context(), corruptToken, validRecord))
			require.NoError(t, owner.Shutdown())
			// Only the durable current log may change; an old-mirror note
			// cannot authorize installation of the replacement identity.
			_, err = ChangeMTCMirror(t.Context(), x.cfg, next, oldNote)
			require.Error(t, err)
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			_, err = ChangeMTCMirror(ctx, x.cfg, next, note)
			require.ErrorIs(t, err, context.Canceled)
			changed, err := ChangeMTCMirror(t.Context(), x.cfg, next, note)
			require.NoError(t, err)
			require.Equal(t, head, changed.Head)
			require.Equal(t, head.Origin, changed.Journal.Origin)
			require.Equal(t, service.MirrorID, changed.MirrorID)
			owner, err = openRoleStore(next.DB, false)
			require.NoError(t, err)
			require.NoError(t, ensureAuthorityRole(owner, next, &options{}))
			require.Error(t, ensureAuthorityRole(owner, x.cfg, &options{}))
			family, err := openConfiguredMTCFamily(t.Context(), owner, next.MTC)
			require.NoError(t, err)
			journal, err = family.Journal(t.Context(), 2, 65535, 65535)
			require.NoError(t, err)
			currentHead, currentNote, found, err := journal.PublishedCheckpoint()
			require.NoError(t, err)
			require.True(t, found)
			require.Equal(t, head, currentHead)
			require.Equal(t, note, currentNote)
			record, _, err := journal.LocalPublicRecord(t.Context())
			require.NoError(t, err)
			require.Empty(t, record.Note)
			require.Equal(t, promoted.CheckedSize, record.CheckedSize)
			require.Equal(t, promoted.CheckedRoot, record.CheckedRoot)
			closed, err := family.Journal(t.Context(), 1, 65535, 65535)
			require.NoError(t, err)
			closedHead, closedNote, found, err := closed.PublishedCheckpoint()
			require.NoError(t, err)
			require.True(t, found)
			require.NoError(t, verifyMTCMirrorChangeNote(x.cfg.MTC, closedHead, closedNote))
			require.Error(t, verifyMTCMirrorChangeNote(next.MTC, closedHead, closedNote))
			require.NoError(t, owner.Shutdown())
			_, err = ChangeMTCMirror(t.Context(), x.cfg, next, note)
			require.ErrorContains(t, err, "previous configuration differs")
			// Perform a second real offline key replacement before closing
			// this journal. Both outgoing public identities must survive.
			key2, err := mldsa.GenerateKey(mldsa.MLDSA44())
			require.NoError(t, err)
			service.MirrorID = []byte{10}
			service.MirrorPublic = key2.Public().(*mldsa.PublicKey).Bytes()
			encoded2, err := pemutil.Serialize(key2, pemutil.WithPassword([]byte("password")))
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(service.MirrorSigningKey, pem.EncodeToMemory(encoded2), 0600))
			wire2, err := json.Marshal(service)
			require.NoError(t, err)
			note2, err := PrepareMTCMirrorChange(t.Context(), next, wire2, []byte("password"))
			require.NoError(t, err)
			again := copyMTCMirrorConfig(next)
			again.MTC.MirrorID, again.MTC.MirrorPublic = service.MirrorID, service.MirrorPublic
			_, err = ChangeMTCMirror(t.Context(), next, again, note2)
			require.NoError(t, err)
			require.NoError(t, os.Remove(service.MirrorSigningKey))
			owner, err = openRoleStore(again.DB, false)
			require.NoError(t, err)
			family, err = openConfiguredMTCFamily(t.Context(), owner, again.MTC)
			require.NoError(t, err)
			journal, err = family.Journal(t.Context(), 2, 65535, 65535)
			require.NoError(t, err)
			for _, outgoing := range []*config.MTCConfig{x.cfg.MTC, next.MTC} {
				historical, found, err := journal.HistoricalMirror(t.Context(), outgoing.MirrorID)
				require.NoError(t, err)
				require.True(t, found)
				require.Equal(t, outgoing.MirrorPublic, historical.Public)
				require.Equal(t, head.Size, historical.Through)
			}
			require.NoError(t, owner.Shutdown())
			next, key = again, key2
			x.cfg = next
			x.options.Runtime.Trust.MirrorID = next.MTC.MirrorID
			x.options.Runtime.Trust.MirrorPublic = key.Public().(*mldsa.PublicKey)
			x.reopen(t)
			reader, options, err := x.selector.current(t.Context())
			require.NoError(t, err)
			recovered, err := reader.Issuer.Complete(t.Context(), [32]byte{2}, now.Add(time.Second))
			require.NoError(t, err)
			require.Equal(t, originalDER, recovered)
			recovered, found, err = reader.Issuer.VerifiedStoredACMECertificate(t.Context(), [32]byte{2}, now)
			require.NoError(t, err)
			require.True(t, found)
			require.Equal(t, originalDER, recovered)
			relative, err := reader.Issuer.StoredLandmarkRelative(t.Context(), [32]byte{2}, now.Add(time.Second))
			require.NoError(t, err)
			require.Equal(t, originalRelative, relative)
			currentTrust := options.Runtime.Trust
			currentTrust.Now = now
			_, err = certificate.VerifyStandalone(originalDER, currentTrust)
			require.Error(t, err, "historical server reads cannot restore client trust in the retired mirror")
			_, err = reader.Issuer.Complete(t.Context(), [32]byte{2}, template.NotAfter.Add(time.Second))
			require.Error(t, err, "normal delivery still enforces expiry")
			_, found, err = reader.Issuer.VerifiedStoredACMECertificate(t.Context(), [32]byte{2}, template.NotAfter.Add(time.Second))
			require.NoError(t, err)
			require.True(t, found, "issuance-fact observation retains its explicit historical contract")
			require.NoError(t, reader.Close())
			rotated, err := x.selector.family.Rotate(t.Context(), 2, x.views,
				options.Runtime.Trust.CAPublic, options.Runtime.Trust.MirrorID, options.Runtime.Trust.MirrorPublic)
			require.NoError(t, err)
			require.Equal(t, uint16(3), rotated)
			x.reopen(t)
			historicalReader, _, err := x.selector.forNumber(t.Context(), 2)
			require.NoError(t, err)
			recovered, found, err = historicalReader.Issuer.VerifiedStoredACMECertificate(t.Context(), [32]byte{2}, now)
			require.NoError(t, err)
			require.True(t, found)
			require.Equal(t, originalDER, recovered, "retired key remains available after journal closure")
			relative, err = historicalReader.Issuer.StoredLandmarkRelative(t.Context(), [32]byte{2}, now.Add(time.Second))
			require.NoError(t, err)
			require.Equal(t, originalRelative, relative)
			require.NoError(t, historicalReader.Close())
			leaf, err := x509.ParseCertificate(originalDER)
			require.NoError(t, err)
			x.options.Runtime.Trust.MaxRevokedRanges = 1
			x.options.Runtime.Trust.RevokedRanges = []certificate.SerialRange{{Start: new(big.Int).Set(leaf.SerialNumber), End: new(big.Int).Add(leaf.SerialNumber, big.NewInt(1))}}
			x.reopen(t)
			reader, _, err = x.selector.forNumber(t.Context(), 2)
			require.NoError(t, err)
			_, err = reader.Issuer.Complete(t.Context(), [32]byte{2}, now)
			require.Error(t, err, "normal delivery still enforces revoked ranges")
			_, err = reader.Issuer.StoredLandmarkRelative(t.Context(), [32]byte{2}, now.Add(time.Second))
			require.Error(t, err)
			require.NoError(t, reader.Close())

			require.Equal(t, guardCalls, x.guardCalls.Load())
			require.Equal(t, mirrorCalls, x.mirrorCalls.Load())
		})
	}
}
