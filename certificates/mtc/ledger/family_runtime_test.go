// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"fmt"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/guard"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/landmark"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ldp"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/mirror"
	mtcruntime "github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/runtime"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/stretchr/testify/require"
)

// These adapters only add the transport context to actual guard/mirror stores.
// Their state, checkpoint validation and signatures are the real components.
type runtimeFamilyGuard struct{ *guard.Store }

func (g runtimeFamilyGuard) Reserve(ctx context.Context, id [32]byte, c checkpoint.Candidate, p []merkle.Hash) (guard.Reservation, error) {
	if err := ctx.Err(); err != nil {
		return guard.Reservation{}, err
	}
	return g.Store.Reserve(id, c, p)
}

func (g runtimeFamilyGuard) Lookup(ctx context.Context, id [32]byte) (guard.Reservation, bool, error) {
	if err := ctx.Err(); err != nil {
		return guard.Reservation{}, false, err
	}
	return g.Store.Lookup(id)
}

func (g runtimeFamilyGuard) Latest(ctx context.Context) (guard.Reservation, bool, error) {
	if err := ctx.Err(); err != nil {
		return guard.Reservation{}, false, err
	}
	return g.Store.Latest()
}

func (g runtimeFamilyGuard) Confirm(ctx context.Context, id [32]byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return g.Store.Confirm(id)
}

type runtimeFamilyMirror struct{ *mirror.FamilyLog }

func (m runtimeFamilyMirror) State(ctx context.Context) (checkpoint.State, error) {
	if err := ctx.Err(); err != nil {
		return checkpoint.State{}, err
	}
	return m.FamilyLog.State()
}

func (m runtimeFamilyMirror) LatestSignature(ctx context.Context) (checkpoint.State, cosign.Signature, bool, error) {
	if err := ctx.Err(); err != nil {
		return checkpoint.State{}, cosign.Signature{}, false, err
	}
	return m.FamilyLog.LatestSignature()
}

func (m runtimeFamilyMirror) Apply(ctx context.Context, c checkpoint.Candidate, records []ledger.Record, p []merkle.Hash, sig cosign.Signature) (cosign.Signature, error) {
	if err := ctx.Err(); err != nil {
		return cosign.Signature{}, err
	}
	return m.FamilyLog.Apply(c, records, p, sig)
}

func (m runtimeFamilyMirror) SignSubtree(ctx context.Context, state checkpoint.State, sig cosign.Signature, start, end uint64, hash merkle.Hash, proof []merkle.Hash) (cosign.Signature, error) {
	if err := ctx.Err(); err != nil {
		return cosign.Signature{}, err
	}
	return m.FamilyLog.SignSubtree(state, sig, start, end, hash, proof)
}

func familyRuntimeOptions(t *testing.T, x *rotationFixture, number uint16) mtcruntime.Options {
	t.Helper()
	g, err := x.guard.Log(number)
	require.NoError(t, err)
	m, err := x.mirror.Log(number)
	require.NoError(t, err)
	return mtcruntime.Options{
		Trust: certificate.Trust{
			Mode: certificate.TrustDirectKey,
			CAID: x.config.CAID, MirrorID: x.mirrorID, LogNumber: number,
			CAPublic: x.ca.Public(), MirrorPublic: x.mirrorSigner.Public(),
			Revocation: certificate.RevocationByPolicyNotRequired,
			Limits:     certificate.DefaultLimits(),
		},
		Signer: x.caPrivate, Guard: runtimeFamilyGuard{g}, Mirror: runtimeFamilyMirror{m},
		MaxEntries: x.config.Capacity, MaxBatch: int(x.config.Capacity),
		LandmarkCadence: time.Second, MaxLifetime: time.Hour,
	}
}

func TestLocalFamilyRuntimeSelection(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			x := newRotationFixture(t, driver)
			ctx := t.Context()
			now := time.Now().UTC().Truncate(time.Second)
			public, _, err := ed25519.GenerateKey(rand.Reader)
			require.NoError(t, err)
			spki, err := x509.MarshalPKIXPublicKey(public)
			require.NoError(t, err)
			template := &x509.Certificate{
				NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
				DNSNames: []string{"example.test"}, KeyUsage: x509.KeyUsageDigitalSignature,
				ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}
			var firstDER []byte
			for number := uint16(1); number <= 2; number++ {
				options := familyRuntimeOptions(t, x, number)
				options.Trust.Purpose = x509.ExtKeyUsageServerAuth
				options.Trust.DNSName = "example.test"
				options.LDP = &mtcruntime.LDPIssuanceOptions{
					ExperimentalOID: "1.3.6.1.4.1.68084.1.2.2.1.1",
					BaseURI:         fmt.Sprintf("https://ldp.example.test/%d/ldp", number), MaxExtensionBytes: 512,
				}
				opened, err := mtcruntime.PrepareLocalFamilyStores(ctx, options, x.family, x.views, x.config)
				require.NoError(t, err)
				origin, err := certificate.LogOrigin(x.config.CAID, number)
				require.NoError(t, err)
				require.Equal(t, origin, opened.Issuer.Origin())
				_, _, found, err := opened.Journal.PublishedCheckpoint()
				require.NoError(t, err)
				require.False(t, found, "preparation must not publish a checkpoint")
				request := [32]byte{byte(number)}
				index, err := opened.Issuer.SubmitContext(ctx, request, template, spki)
				require.NoError(t, err)
				require.Zero(t, index)
				_, err = opened.Worker.Step(ctx)
				require.NoError(t, err)
				published, note, found, err := opened.Journal.PublishedCheckpoint()
				require.NoError(t, err)
				require.True(t, found)
				require.Equal(t, uint64(1), published.Size)
				require.Equal(t, origin, published.Origin)
				require.NotEmpty(t, note)
				der, err := opened.Issuer.Complete(ctx, request, now)
				require.NoError(t, err)
				trust := options.Trust
				trust.Now = now
				cert, err := certificate.VerifyStandalone(der, trust)
				require.NoError(t, err)
				require.Equal(t, uint64(number)<<48, cert.SerialNumber.Uint64())
				uris, err := ldp.ParseExtension(cert, options.LDP.ExperimentalOID, 1, 512)
				require.NoError(t, err)
				require.Equal(t, []string{options.LDP.BaseURI}, uris)
				if number == 1 {
					firstDER = der
				}
				require.Equal(t, number+1, x.rotate(t, number))
				_, err = opened.Issuer.SubmitContext(ctx, [32]byte{9}, template, spki)
				require.ErrorIs(t, err, ledger.ErrClosedJournal)
				again, err := opened.Issuer.Complete(ctx, request, now)
				require.NoError(t, err)
				require.Equal(t, der, again)
				require.NoError(t, opened.Close())
			}
			// Selection did not bind a manager for either individual journal.
			manager, err := landmark.NewFamily(x.family, ledger.FamilyLandmarkOptions{
				Cadence: time.Second, MaxLifetime: time.Hour, MaxScanEntries: 1, MaxActive: 8,
			})
			require.NoError(t, err)
			require.NotNil(t, manager)
			_, err = landmark.NewFamily(x.family, ledger.FamilyLandmarkOptions{
				Cadence: time.Second, MaxLifetime: time.Hour, MaxScanEntries: 1, MaxActive: 8,
			})
			require.Error(t, err)
			x.reopen(t)
			old, err := mtcruntime.PrepareLocalFamilyStores(ctx, familyRuntimeOptions(t, x, 1), x.family, x.views, x.config)
			require.NoError(t, err)
			defer old.Close()
			state, _, found, err := old.Journal.PublishedCheckpoint()
			require.NoError(t, err)
			require.True(t, found)
			require.Equal(t, uint64(1), state.Size)
			der, err := old.Issuer.Complete(ctx, [32]byte{1}, now)
			require.NoError(t, err)
			require.Equal(t, firstDER, der)
			_, current, err := x.family.Current(ctx)
			require.NoError(t, err)
			require.Equal(t, uint16(3), current, "historical selection must not change the current log")
		})
	}
}

func TestLocalFamilyRuntimeRefusesSubstitution(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			x := newRotationFixture(t, driver)
			ctx := t.Context()
			options := familyRuntimeOptions(t, x, 1)
			for _, change := range []func(*mtcruntime.Options){
				func(o *mtcruntime.Options) { o.Trust.LogNumber = 0 },
				func(o *mtcruntime.Options) { o.Trust.LogNumber = 2 },
				func(o *mtcruntime.Options) { o.Trust.CAID = []byte{9} },
				func(o *mtcruntime.Options) { o.MaxEntries++ },
				func(o *mtcruntime.Options) { o.Trust.CAPublic = x.mirrorSigner.Public() },
				func(o *mtcruntime.Options) { o.Signer = (*mldsa.PrivateKey)(nil) },
				func(o *mtcruntime.Options) { o.Guard = nil },
				func(o *mtcruntime.Options) { o.Mirror = nil },
				func(o *mtcruntime.Options) { o.JournalPath = "unexpected" },
				func(o *mtcruntime.Options) { o.ViewPath = "unexpected" },
			} {
				bad := options
				change(&bad)
				_, err := mtcruntime.PrepareLocalFamilyStores(ctx, bad, x.family, x.views, x.config)
				require.Error(t, err)
			}
			badConfig := x.config
			badConfig.Last++
			_, err := mtcruntime.PrepareLocalFamilyStores(ctx, options, x.family, x.views, badConfig)
			require.Error(t, err)
			other := newRotationFixture(t, driver)
			_, err = mtcruntime.PrepareLocalFamilyStores(ctx, options, x.family, other.views, x.config)
			require.Error(t, err)
			canceled, cancel := context.WithCancel(ctx)
			cancel()
			_, err = mtcruntime.PrepareLocalFamilyStores(canceled, options, x.family, x.views, x.config)
			require.ErrorIs(t, err, context.Canceled)
			_, err = mtcruntime.PrepareLocalFamilyStores(nil, options, x.family, x.views, x.config)
			require.Error(t, err)
			x.publish(t, 1, x.append(t, 1))
			x.rotate(t, 1)
			for _, change := range []func(*mtcruntime.Options){
				func(o *mtcruntime.Options) { o.Trust.MirrorID = []byte{9} },
				func(o *mtcruntime.Options) { o.Trust.MirrorPublic = other.mirrorSigner.Public() },
			} {
				bad := options
				change(&bad)
				_, err = mtcruntime.PrepareLocalFamilyStores(ctx, bad, x.family, x.views, x.config)
				require.Error(t, err, "historical mirror must not be replaced by the configured current mirror")
			}
		})
	}
}
