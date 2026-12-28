// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func (f mtcPeerRegistry) activate(t *testing.T, g *registry.Guard, id registry.MTCIdentity) registry.Activation {
	t.Helper()
	q := registry.Proposal{
		Authority:    f.config.Site.Authority,
		Epoch:        f.config.Epoch,
		Expected:     f.config.Revision,
		Approval:     sha256.Sum256([]byte("authorized test activation")),
		Policy:       sha256.Sum256([]byte("X509 test policy")),
		Participants: []uuid.UUID{f.config.Site.Domain, id.Domain},
		Spec: registry.RevisionSpec{
			Issuers: []registry.IssuerSpec{{
				Path:    f.path,
				KeyRef:  f.config.Site.KeyPlan,
				Profile: decision.Algorithm{Name: "ECDSA", Curve: "P-256"},
				State:   decision.Active,
			}},
			Bindings: []registry.IssuerBinding{{
				Protocol:    registry.ACME,
				Provisioner: "acme",
				Fixed:       f.path.Generation,
			}, {
				Protocol:    registry.Native,
				Provisioner: "native",
				Fixed:       f.path.Generation,
			}},
		},
	}
	ref, err := f.store.PrepareRevision(q, time.Now())
	require.NoError(t, err)
	a := registry.Activation{
		Candidate:  ref,
		Expected:   registry.Revision{Number: q.Expected, Candidate: q.Previous},
		Epoch:      q.Epoch,
		Authority:  q.Authority,
		Policy:     q.Policy,
		Approval:   q.Approval,
		OtherRoles: []identity.PublicKey{},
		Signers: []registry.SignerBinding{{
			Path:     f.path,
			KeyRef:   f.config.Site.KeyPlan,
			Provider: f.config.Site.KeyPlan,
			Prove: func(ctx context.Context, challenge registry.Digest) ([]byte, error) {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				subject, err := registry.ReadinessSubject(challenge)
				if err != nil {
					return nil, err
				}
				return f.source.CreateCSR(subject, f.root.RawSubjectPublicKeyInfo)
			},
		}},
	}
	head, err := g.Activate(t.Context(), f.store, a)
	require.NoError(t, err)
	a.Expected = head
	return a
}

func (f mtcPeerRegistry) reserveSubject(t *testing.T, g *registry.Guard, signer crypto.Signer) error {
	t.Helper()
	spki, err := x509.MarshalPKIXPublicKey(signer.Public())
	require.NoError(t, err)
	algorithm, err := asn1.Marshal(pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}})
	require.NoError(t, err)
	template := &x509.Certificate{
		Subject:   pkix.Name{CommonName: "leaf.example.test"},
		KeyUsage:  x509.KeyUsageDigitalSignature,
		NotBefore: time.Now().Add(-time.Minute),
		NotAfter:  time.Now().Add(time.Minute),
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: template.Subject}, signer)
	require.NoError(t, err)
	parsedCSR, err := x509.ParseCertificateRequest(csr)
	require.NoError(t, err)
	require.NoError(t, parsedCSR.CheckSignature())
	csrHash := sha256.Sum256(csr)
	tbs, err := composite.MarshalUnsignedX509Template(template, f.root.RawSubject, spki, algorithm, 3,
		composite.DERLimits{MaxBytes: composite.MaxTransportChainDERBytes, MaxDepth: 32, MaxElements: 10000})
	require.NoError(t, err)
	digest := sha256.Sum256(tbs)
	head, err := f.store.CurrentRevision()
	require.NoError(t, err)
	assignment, err := g.AssignIssuer(t.Context(), f.store, head, registry.Selection{
		Protocol:    registry.Native,
		Provisioner: "native",
		Intent:      digest,
		Principal:   digest,
		RequestHash: digest,
		CSRHash:     csrHash,
	})
	require.NoError(t, err)
	_, err = f.store.Reserve(registry.Request{
		Operation:   registry.Issue,
		Protocol:    registry.Native,
		Intent:      digest,
		Principal:   digest,
		Provisioner: sha256.Sum256([]byte("native")),
		Assignment:  assignment,
		CSRHash:     csrHash,
		RequestHash: digest,
		TBSHash:     digest,
		Profile:     digest,
		Proof:       digest,
		Publication: digest,
		Revision:    assignment.Revision.Number,
		Path:        f.path,
		Serial:      "3",
		SPKI:        spki,
	})
	return err
}

func TestMTCParticipantIdentityAndClosure(t *testing.T) {
	withRealMTCParticipant(t, func(t *testing.T, ca *CA, participant registry.MTCParticipant, id registry.MTCIdentity) {
		f := newMTCPeerRegistry(t)
		_, err := registry.NewGuardWithMTC([]*registry.Store{f.store}, []registry.MTCParticipant{participant, participant}, 300*time.Second, 16)
		require.ErrorIs(t, err, registry.ErrConflict)
		require.NoError(t, f.store.CheckNonCAKey(id.CA), "failed preflight must not reserve material")
		_, err = registry.NewGuardWithMTC([]*registry.Store{f.store}, []registry.MTCParticipant{nil}, 300*time.Second, 16)
		require.ErrorIs(t, err, registry.ErrInvalid)
		g, err := registry.NewGuardWithMTC([]*registry.Store{f.store}, []registry.MTCParticipant{participant}, 300*time.Second, 16)
		require.NoError(t, err)
		activation := f.activate(t, g, id)
		require.NoError(t, g.CheckCurrent(t.Context(), f.store, activation))
		require.ErrorIs(t, g.ReserveEnrollmentKey(t.Context(), f.store, activation.Expected, id.CA), registry.ErrConflict)
		require.ErrorIs(t, g.ReserveServiceRoles(t.Context(), f.store, activation.Expected, id.Mirror, nil, nil), registry.ErrConflict)
		require.ErrorIs(t, f.reserveSubject(t, g, ca.mtc.options.Runtime.Signer), registry.ErrConflict)
		freshKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		require.NoError(t, f.reserveSubject(t, g, freshKey), "independent subjects remain admissible")
		original, err := participant.MTCIdentity()
		require.NoError(t, err)
		id.CAID[0] ^= 1
		id.MirrorID[0] ^= 1
		again, err := participant.MTCIdentity()
		require.NoError(t, err)
		require.Equal(t, original, again, "public observations must own their byte slices")
		store, ok := ca.auth.GetDatabase().(*authoritydb.DB)
		require.True(t, ok)
		raw, err := store.GetBounded(authorityRoleTable, authorityRoleKey, 4096)
		require.NoError(t, err)
		var changed authorityRoleRecord
		require.NoError(t, json.Unmarshal(raw, &changed))
		changed.AuthorityID = uuid.NewString()
		wire, err := json.Marshal(changed)
		require.NoError(t, err)
		require.NoError(t, store.Set(authorityRoleTable, authorityRoleKey, wire))
		_, err = participant.MTCIdentity()
		require.ErrorContains(t, err, "authority role changed")
		_, err = ca.MTCParticipant()
		require.ErrorContains(t, err, "authority role changed", "a new accessor must not bless a changed role")
		err = g.CheckCurrent(t.Context(), f.store, activation)
		require.ErrorIs(t, err, registry.ErrStore)
		require.True(t, strings.Contains(err.Error(), "authority role changed"), "specific public diagnostic must survive")
		require.NoError(t, store.Set(authorityRoleTable, authorityRoleKey, raw))
		require.NoError(t, g.CheckCurrent(t.Context(), f.store, activation))
		require.NoError(t, ca.Stop())
		_, err = participant.MTCIdentity()
		require.ErrorContains(t, err, "authority role is unavailable")
		require.ErrorIs(t, g.CheckCurrent(t.Context(), f.store, activation), registry.ErrStore)
		_, err = ca.MTCParticipant()
		require.Error(t, err)
	})
}

func TestMTCParticipantRejectsDuplicateOrigins(t *testing.T) {
	withRealMTCParticipant(t, func(t *testing.T, _ *CA, first registry.MTCParticipant, a registry.MTCIdentity) {
		withRealMTCParticipant(t, func(t *testing.T, _ *CA, second registry.MTCParticipant, b registry.MTCIdentity) {
			require.NotEqual(t, a.Domain, b.Domain)
			require.Equal(t, a.Origin, b.Origin)
			f := newMTCPeerRegistry(t)
			_, err := registry.NewGuardWithMTC([]*registry.Store{f.store}, []registry.MTCParticipant{first, second}, 300*time.Second, 16)
			require.ErrorIs(t, err, registry.ErrConflict)
			require.NoError(t, f.store.CheckNonCAKey(a.CA))
			require.NoError(t, f.store.CheckNonCAKey(b.CA))
		})
	})
}
