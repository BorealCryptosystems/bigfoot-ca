// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"encoding/base64"
	"path"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/popkem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
	"github.com/stretchr/testify/require"
)

// The short lifetime applies only to the order. It does not change the
// certificate lifetime, signer policy or the 300-second test supervisor.
func (f *boundPoPFixture) expiring(t *testing.T) {
	t.Helper()
	public, err := f.key.PublicKey()
	require.NoError(t, err)
	challenge, err := popkem.NewChallenge(public, f.rawOrder)
	require.NoError(t, err)
	order := *f.order
	order.ID = ""
	order.AuthorizationIDs = nil
	order.Status = acme.StatusPending
	order.ExpiresAt = time.Now().UTC().Add(10 * time.Second)
	var auths []*acme.Authorization
	for _, identifier := range order.Identifiers {
		ch := &acme.Challenge{
			AccountID: order.AccountID,
			Status:    acme.StatusPending,
			Type:      acme.HTTP01,
		}
		if identifier.Type == acme.PoP {
			ch.Type = acme.POP01
			ch.Key = base64.RawURLEncoding.EncodeToString(f.spki)
			ch.ChallengeCiphertext = base64.RawURLEncoding.EncodeToString(challenge.Ciphertext)
		}
		auths = append(auths, &acme.Authorization{
			AccountID:  order.AccountID,
			Status:     acme.StatusPending,
			ExpiresAt:  order.ExpiresAt,
			Identifier: identifier,
			Challenges: []*acme.Challenge{ch},
		})
	}
	require.NoError(t, f.db.CreatePoPOrder(t.Context(), &order, auths, challenge.Verifier))
	account, err := f.db.GetAccount(t.Context(), order.AccountID)
	require.NoError(t, err)
	proof, err := popkem.ClientProof(f.key, challenge.Ciphertext, f.rawOrder)
	require.NoError(t, err)
	defer clear(proof)
	for _, az := range auths {
		if az.Identifier.Type == acme.PoP {
			_, err = f.db.VerifyPoPChallenge(t.Context(), account, az.ID, az.Challenges[0].ID, proof)
			require.NoError(t, err)
		} else {
			ch := az.Challenges[0]
			ch.Status = acme.StatusValid
			require.NoError(t, f.db.UpdateChallenge(t.Context(), ch))
		}
	}
	require.NoError(t, order.UpdateStatus(t.Context(), f.db))
	require.Equal(t, acme.StatusReady, order.Status)
	f.location = strings.TrimSuffix(f.location, path.Base(f.location)) + order.ID
	f.order = &order
}

func TestRoutedPoPExpiry(t *testing.T) {
	for _, moment := range []string{"early", "late", "unknown"} {
		t.Run(moment, func(t *testing.T) {
			f := newBoundPoPFixture(t, mlkem.MLKEM768)
			f.expiring(t)
			cut := "before-journal"
			if moment == "early" {
				f.afterResult = func() { waitPastACMEExpiry(t, f.order.ExpiresAt) }
			}
			if moment == "late" {
				f.afterClaim = func() { waitPastACMEExpiry(t, f.order.ExpiresAt) }
			}
			if moment == "unknown" {
				cut = "after-claim"
			}
			raw, _ := f.cut(t, cut)
			waitPastACMEExpiry(t, f.order.ExpiresAt)
			f.restart(t)
			observed, err := f.client.GetOrderContext(t.Context(), f.location)
			if moment == "early" {
				require.NoError(t, err)
				require.Equal(t, acme.StatusValid, observed.Status)
				stored, err := f.db.GetOrder(t.Context(), f.order.ID)
				require.NoError(t, err)
				cert, err := f.db.GetCertificate(t.Context(), stored.CertificateID)
				require.NoError(t, err)
				require.Equal(t, raw[0], cert.Leaf.Raw)
			} else {
				if moment == "late" {
					require.Error(t, err)
				} else {
					require.NoError(t, err)
				}
				stored, err := f.db.GetOrder(t.Context(), f.order.ID)
				require.NoError(t, err)
				require.Equal(t, acme.StatusProcessing, stored.Status)
				require.Empty(t, stored.CertificateID)
			}
		})
	}
}
