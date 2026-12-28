// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/issuer"
	"github.com/stretchr/testify/require"
)

// Issue a real X.509 certificate for the same subject before attaching the
// shared guard. Its authorized keyCompromise revocation then exercises the
// actual durable block and key exclusion used by MTC completion.
func completedMTCSubjectPeer(t *testing.T, peer mtcPeerRegistry, template *x509.Certificate, spki []byte) registry.RevocationAuthorization {
	t.Helper()
	publication, err := peer.store.RegisterCRLScope(registry.CRLScope{
		Owner: peer.path,
		IDP:   "https://append.example.test/issuer.crl",
	})
	require.NoError(t, err)
	public, err := x509.ParsePKIXPublicKey(spki)
	require.NoError(t, err)
	leafTemplate := *template
	leafTemplate.SerialNumber = big.NewInt(3)
	leafTemplate.CRLDistributionPoints = []string{"https://append.example.test/issuer.crl"}
	der, err := x509.CreateCertificate(rand.Reader, &leafTemplate, peer.root, public, peer.key)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	digest := sha256.Sum256(der)
	head, err := peer.store.CurrentRevision()
	require.NoError(t, err)
	id, err := peer.store.Reserve(registry.Request{
		Protocol:    registry.Native,
		Operation:   registry.Issue,
		Intent:      digest,
		Principal:   digest,
		Provisioner: sha256.Sum256([]byte("native")),
		RequestHash: digest,
		TBSHash:     sha256.Sum256(leaf.RawTBSCertificate),
		Profile:     digest,
		Proof:       digest,
		Publication: publication,
		Revision:    head.Number,
		Path:        peer.path,
		Serial:      "3",
		SPKI:        spki,
	})
	require.NoError(t, err)
	require.NoError(t, peer.store.Complete(id, der, time.Now()))
	profile, err := peer.store.IssuedProfile(id)
	require.NoError(t, err)
	scope := decision.Scope{
		Protocol: decision.Native, Generation: peer.path.Generation,
		Signer:  decision.Algorithm{Name: "ECDSA", Curve: "P-256"},
		Subject: profile, Provisioner: "native", Population: "testing",
	}
	return registry.RevocationAuthorization{
		Request: registry.RevocationRequest{
			Authority: peer.store.AuthorityID(), Epoch: peer.store.Epoch(), Revision: head.Number,
			Issuance: id, Reason: 1, At: time.Now().UTC().Truncate(time.Second), Actor: digest, Proof: digest,
		},
		Facts: decision.Request{
			Scope: scope, State: decision.Active, Authorized: true,
			Intent: decision.Revoke, Proof: decision.AuthorizedRevocation,
		},
		Policy: decision.Policy{Scope: scope, Global: decision.Rights{Revoke: decision.Allow}},
	}
}

func TestMTCLocalCompletionRechecksBlockedSubject(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		for _, completedFirst := range []bool{false, true} {
			name := "blocked-before-first-completion"
			if completedFirst {
				name = "historical-result-after-block"
			}
			t.Run(driver+"/"+name, func(t *testing.T) {
				withRealMTCParticipantDriver(t, driver, func(t *testing.T, ca *CA, participant registry.MTCParticipant, _ registry.MTCIdentity) {
					peer := newMTCPeerRegistry(t)
					template, spki := mtcAppendSubject(t)
					grant := completedMTCSubjectPeer(t, peer, template, spki)
					guard, err := registry.NewGuardWithMTC([]*registry.Store{peer.store}, []registry.MTCParticipant{participant}, 300*time.Second, 16)
					require.NoError(t, err)
					engine := ca.mtc.runtime.Issuer
					require.ErrorIs(t, engine.BindLocalKeyAdmission(nil, nil), issuer.ErrInvalid)
					require.NoError(t, ca.BindMTCAppendGuard(t.Context(), guard))
					request := sha256.Sum256(spki)
					_, err = engine.SubmitContext(t.Context(), request, template, spki)
					require.NoError(t, err)
					advanced, err := ca.mtc.runtime.Worker.Step(t.Context())
					require.NoError(t, err)
					require.True(t, advanced)
					advanced, err = ca.mtc.runtime.Landmark.Step(time.Now())
					require.NoError(t, err)
					require.True(t, advanced)
					var original, relative []byte
					if completedFirst {
						original, err = engine.Complete(t.Context(), request, time.Now())
						require.NoError(t, err)
						relative, err = engine.CompleteLandmarkRelative(t.Context(), request, time.Now())
						require.NoError(t, err)
					}
					before, err := ca.mtc.runtime.Journal.State()
					require.NoError(t, err)
					revoked, err := guard.Revoke(t.Context(), peer.store, grant)
					require.NoError(t, err)
					require.Equal(t, "3", revoked.Serial)
					got, err := engine.Complete(t.Context(), request, time.Now())
					if completedFirst {
						require.NoError(t, err)
						require.Equal(t, original, got)
					} else {
						require.ErrorIs(t, err, registry.ErrConflict)
						require.Empty(t, got)
					}
					compact, err := engine.CompleteLandmarkRelative(t.Context(), request, time.Now())
					if completedFirst {
						require.NoError(t, err)
						require.Equal(t, relative, compact)
					} else {
						require.ErrorIs(t, err, registry.ErrConflict)
						require.Empty(t, compact)
					}
					stored, found, err := engine.StoredACMECertificate(request)
					require.NoError(t, err)
					require.Equal(t, completedFirst, found)
					require.Equal(t, original, stored)
					after, err := ca.mtc.runtime.Journal.State()
					require.NoError(t, err)
					require.Equal(t, before, after)
				})
			})
		}
	}
}
