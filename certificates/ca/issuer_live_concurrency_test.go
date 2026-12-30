// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"encoding/hex"
	"net/http"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestIssuerLiveActivationCompetition(t *testing.T) {
	for _, operation := range []string{"withdraw", "stage"} {
		t.Run(operation, func(t *testing.T) {
			f := issuerFileSetupMode(t, "softkms", true)
			f.doc.Administration[0].Validate = true
			f.doc.Administration[0].Activate = true
			writeIssuerDocument(t, f.filename, f.doc)
			s, err := LoadIssuerService(t.Context(), f.cfg, f.filename)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, s.Close()) })
			instance, err := New(f.cfg, WithQuiet(true), WithIssuerService(s.Service()))
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, instance.Stop()) })
			roots := serveBudgetListener(t, instance, instance.srv, f.listeners[0])
			root, err := authority.LoadServiceTLSRoot(f.cfg.ServiceTLS.Root)
			require.NoError(t, err)
			roots.AddCert(root)
			serveBudgetListener(t, instance, instance.insecureSrv, f.listeners[1])
			client := newTransitionClient(t, f.cfg, roots, f.signer)
			admin := issuerFileAdminClient(t, f, "operator")
			proposal := liveIssuerAppend(t, s, f.cfg, f.doc, func() {
				client.issue(t, "waiting-parent.example", false, uuid.Nil, http.StatusCreated)
			})
			proposal.ref, err = s.PrepareNextIssuerRevision(t.Context(), f.cfg, proposal.next, proposal.filename)
			require.NoError(t, err)
			require.NoError(t, s.PublishNextIssuerCRL(t.Context(), f.cfg, proposal.next, proposal.filename, proposal.ref, proposal.scope))
			require.NoError(t, s.StageIssuerRevision(t.Context(), f.cfg, proposal.next, proposal.filename, proposal.ref))
			input := IssuerRevisionRequest{Authority: s.store.AuthorityID().String(), Epoch: s.store.Epoch(), ExpectedRevision: f.doc.Revision.Number, Candidate: hex.EncodeToString(proposal.ref[:])}
			_, err = admin.ValidateIssuerRevisionWithContext(t.Context(), input)
			require.NoError(t, err)
			start := make(chan struct{})
			activation, competing := make(chan error, 1), make(chan error, 1)
			go func() {
				<-start
				_, err := admin.ActivateIssuerRevisionWithContext(t.Context(), input)
				activation <- err
			}()
			go func() {
				<-start
				if operation == "withdraw" {
					competing <- s.WithdrawIssuerRevision(t.Context())
				} else {
					competing <- s.StageIssuerRevision(t.Context(), f.cfg, proposal.next, proposal.filename, proposal.ref)
				}
			}()
			close(start)
			activationErr, otherErr := <-activation, <-competing
			if operation == "withdraw" {
				require.NoError(t, otherErr)
			} else {
				require.ErrorIs(t, otherErr, registry.ErrConflict)
			}
			head, err := s.store.CurrentRevision()
			require.NoError(t, err)
			if activationErr != nil {
				var refused *IssuerAdminError
				require.ErrorAs(t, activationErr, &refused)
				if operation == "withdraw" {
					// Withdraw can win before selection (404) or contend while
					// activation takes its slot (409); both are definite refusals.
					require.Contains(t, []int{http.StatusNotFound, http.StatusConflict}, refused.HTTPStatus)
				} else {
					require.Equal(t, http.StatusConflict, refused.HTTPStatus)
				}
				require.Equal(t, f.doc.Revision, head)
				// Only a definite refusal permits a new, explicitly staged attempt.
				require.NoError(t, s.WithdrawIssuerRevision(t.Context()))
				require.NoError(t, s.StageIssuerRevision(t.Context(), f.cfg, proposal.next, proposal.filename, proposal.ref))
				_, err = admin.ActivateIssuerRevisionWithContext(t.Context(), input)
				require.NoError(t, err)
			}
			head, err = s.store.CurrentRevision()
			require.NoError(t, err)
			require.Equal(t, f.doc.Revision.Number+1, head.Number)
			require.Equal(t, proposal.ref, head.Candidate)
			require.NoError(t, s.WithdrawIssuerRevision(t.Context()))
			leaf := client.issue(t, "after-competition.example", false, uuid.Nil, http.StatusCreated)
			require.Equal(t, proposal.issuer, leaf.issuer.Raw)
			pool := s.providerPool()
			pool.mu.Lock()
			users := pool.entries["softkms"].users
			pool.mu.Unlock()
			require.Equal(t, 1, users, "withdrawal must not close the activated catalog or leak the losing one")
		})
	}
}
