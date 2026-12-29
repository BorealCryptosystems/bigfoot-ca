// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"math/big"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/stretchr/testify/require"
)

func TestMTCSharedAppendRevocation(t *testing.T) {
	for _, backend := range []struct {
		name   string
		prefix string
	}{
		{name: "postgresql", prefix: "BIGFOOT_MTC_SQL_TEST_POSTGRES_"},
		{name: "mysql", prefix: "BIGFOOT_MTC_SQL_TEST_MYSQL_"},
	} {
		t.Run(backend.name, func(t *testing.T) {
			if os.Getenv(backend.prefix+"INIT_DSN") == "" {
				t.Skip("requires isolated real shared stores")
			}
			runConfiguredMTCServiceCaseWithMirrorHook(t,
				func(t *testing.T, cfg *config.Config) {
					prepareRealMTCSQLConfig(t, cfg, backend.name, backend.prefix)
				}, func(cfg *config.Config) {
					cfg.MTC.TransportTimeout = &provisioner.Duration{Duration: 300 * time.Second}
				}, inspectMTCSharedAppendRevocation, nil, nil)
		})
	}
}

// Prepare real, independently issued X.509 leaves before installing the shared
// key guard. Their subsequent compromise revocations use the public registry
// API; no direct key-block mutation or replacement business component is used.
func prepareMTCSharedRevocation(t *testing.T, peer mtcPeerRegistry,
	template *x509.Certificate, spki []byte, serial int64, publication registry.Digest,
) registry.RevocationAuthorization {
	t.Helper()
	public, err := x509.ParsePKIXPublicKey(spki)
	require.NoError(t, err)
	leaf := *template
	leaf.SerialNumber = big.NewInt(serial)
	der, err := x509.CreateCertificate(rand.Reader, &leaf, peer.root, public, peer.key)
	require.NoError(t, err)
	parsed, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	head, err := peer.store.CurrentRevision()
	require.NoError(t, err)
	intent := sha256.Sum256(der)
	id, err := peer.store.Reserve(registry.Request{
		Protocol: registry.Native, Operation: registry.Issue,
		Intent: intent, Principal: sha256.Sum256([]byte("fixture-principal")),
		Provisioner: sha256.Sum256([]byte("native")),
		RequestHash: intent, TBSHash: sha256.Sum256(parsed.RawTBSCertificate),
		Profile:     sha256.Sum256([]byte("ECDSA-P256")),
		Proof:       sha256.Sum256([]byte("fixture-authorization")),
		Publication: publication, Revision: head.Number, Path: peer.path,
		Serial: leaf.SerialNumber.String(), SPKI: spki,
	})
	require.NoError(t, err)
	require.NoError(t, peer.store.Complete(id, der, time.Now()))
	profile, err := peer.store.IssuedProfile(id)
	require.NoError(t, err)
	state, err := peer.store.IssuerState(peer.path.Generation)
	require.NoError(t, err)
	scope := decision.Scope{
		Protocol: decision.Native, Generation: peer.path.Generation,
		Signer:  decision.Algorithm{Name: "ECDSA", Curve: "P-256"},
		Subject: profile, Provisioner: "native", Population: "shared-append",
	}
	return registry.RevocationAuthorization{
		Request: registry.RevocationRequest{
			Issuance: id, Authority: peer.store.AuthorityID(), Epoch: peer.store.Epoch(),
			Revision: head.Number, Reason: 1, At: time.Now().UTC().Truncate(time.Second),
			Actor: sha256.Sum256([]byte("authorized-revoker")),
			Proof: sha256.Sum256([]byte("key-compromise-revocation")),
		},
		Facts: decision.Request{
			Scope: scope, Intent: decision.Revoke, State: state,
			Authorized: true, Proof: decision.AuthorizedRevocation,
		},
		Policy: decision.Policy{Scope: scope, Global: decision.Rights{Revoke: decision.Allow}},
	}
}

func inspectMTCSharedAppendRevocation(t *testing.T, instance *CA, startup error,
	_ *config.Config, _ mtcOptions, _ []net.Listener,
) {
	t.Helper()
	require.NoError(t, startup)
	require.True(t, instance.mtc.sqlFenced)
	participant, err := instance.MTCParticipant()
	require.NoError(t, err)
	id, err := participant.MTCIdentity()
	require.NoError(t, err)
	peer := newMTCPeerRegistry(t)
	publication, err := peer.store.RegisterCRLScope(registry.CRLScope{
		Owner: peer.path, IDP: "https://fixture.example.test/crl",
	})
	require.NoError(t, err)
	first, firstSPKI := mtcAppendSubject(t)
	second, secondSPKI := mtcAppendSubject(t)
	firstGrant := prepareMTCSharedRevocation(t, peer, first, firstSPKI, 3, publication)
	secondGrant := prepareMTCSharedRevocation(t, peer, second, secondSPKI, 4, publication)
	guard, err := registry.NewGuardWithMTC([]*registry.Store{peer.store},
		[]registry.MTCParticipant{participant}, 300*time.Second, 16)
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Second)
	defer cancel()
	entered, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	engine := instance.mtc.runtime.Issuer
	third, thirdSPKI := mtcAppendSubject(t)
	// Only scheduling and an acknowledgement fault are injected. The actual
	// registry guard, SQL transaction, result lookup and effect store all run.
	require.NoError(t, engine.BindLocalAppendAdmission(func(ctx context.Context, spki []byte, appendEntry func() error) error {
		key, err := identity.ParseSPKI(spki)
		if err != nil {
			return err
		}
		return guard.WithMTCAppend(ctx, id.Domain, key, func() error {
			calls.Add(1)
			if bytes.Equal(spki, secondSPKI) {
				close(entered)
				select {
				case <-release:
				case <-ctx.Done():
					return ctx.Err()
				}
			}
			if err := appendEntry(); err != nil {
				return err
			}
			if bytes.Equal(spki, thirdSPKI) {
				return ledger.ErrUncertain
			}
			return nil
		})
	}))

	// A durable key-compromise revocation precedes the first attempted append.
	_, err = guard.Revoke(ctx, peer.store, firstGrant)
	require.NoError(t, err)
	firstRequest := sha256.Sum256([]byte("revoked before append"))
	_, err = engine.SubmitContext(ctx, firstRequest, first, firstSPKI)
	require.ErrorIs(t, err, registry.ErrConflict)
	require.Zero(t, calls.Load())
	limit := instance.mtc.options.Runtime.Trust.Limits.MaxCertificateBytes
	_, _, _, found, err := instance.mtc.runtime.Journal.LookupIssuance(firstRequest, limit, limit)
	require.NoError(t, err)
	require.False(t, found)

	// The other subject enters the real append exclusion before revocation is
	// started. The registry unit proof covers deterministic queue contention;
	// this integration proof checks the actual shared-store effect and result.
	secondRequest := sha256.Sum256([]byte("append before revocation"))
	written, revoked := make(chan error, 1), make(chan error, 1)
	go func() {
		_, err := engine.SubmitContext(ctx, secondRequest, second, secondSPKI)
		written <- err
	}()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	started := make(chan struct{})
	go func() {
		close(started)
		_, err := guard.Revoke(ctx, peer.store, secondGrant)
		revoked <- err
	}()
	<-started
	close(release)
	require.NoError(t, <-written)
	require.NoError(t, <-revoked)
	for _, grant := range []registry.RevocationAuthorization{firstGrant, secondGrant} {
		durable, err := peer.store.Revocation(grant.Request.Issuance)
		require.NoError(t, err)
		require.Equal(t, grant.Request, durable.Request)
	}
	index, entry, payload, found, err := instance.mtc.runtime.Journal.LookupIssuance(secondRequest, limit, limit)
	require.NoError(t, err)
	require.True(t, found)
	require.Zero(t, index)
	require.NotEmpty(t, entry)
	require.NotEmpty(t, payload)
	_, err = engine.SubmitContext(ctx, sha256.Sum256([]byte("new request for revoked key")), second, secondSPKI)
	require.ErrorIs(t, err, registry.ErrConflict)
	observed, err := engine.SubmitContext(ctx, secondRequest, second, secondSPKI)
	require.NoError(t, err)
	require.Equal(t, index, observed)
	require.EqualValues(t, 1, calls.Load())

	// Losing the acknowledgement after the real write must not repeat it.
	thirdRequest := sha256.Sum256([]byte("lost append acknowledgement"))
	index, err = engine.SubmitContext(ctx, thirdRequest, third, thirdSPKI)
	require.NoError(t, err, "exact durable readback resolves the injected uncertainty")
	require.EqualValues(t, 1, index)
	_, err = engine.SubmitContext(ctx, thirdRequest, third, thirdSPKI)
	require.NoError(t, err)
	require.EqualValues(t, 2, calls.Load())
	before, err := instance.mtc.runtime.Journal.State()
	require.NoError(t, err)
	require.EqualValues(t, 2, before.Size)

	// Close the actual nosql owner's pinned session, without closing its read
	// pool. This tests lease loss, not a server crash or a simulated transport.
	store, ok := instance.auth.GetDatabase().(*authoritydb.DB)
	require.True(t, ok)
	require.NoError(t, store.ReleaseSQLAuthorityFence())
	require.Error(t, store.AuthorityFenceHealth())
	_, err = engine.SubmitContext(ctx, sha256.Sum256([]byte("stale owner")), third, thirdSPKI)
	require.Error(t, err)
	require.EqualValues(t, 2, calls.Load())
	after, err := instance.mtc.runtime.Journal.State()
	require.NoError(t, err)
	require.Equal(t, before, after)
	_, oldEntry, oldPayload, found, err := instance.mtc.runtime.Journal.LookupIssuance(secondRequest, limit, limit)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, entry, oldEntry)
	require.Equal(t, payload, oldPayload)
}
