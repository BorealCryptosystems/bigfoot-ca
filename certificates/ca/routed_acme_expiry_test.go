// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"encoding/json"
	"errors"
	"net/http"
	"path"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
)

func (f *preparedACMEFixture) expiringOrder(t *testing.T) {
	t.Helper()
	ctx := t.Context()
	authorization, err := f.db.GetAuthorization(ctx, f.order.AuthorizationIDs[0])
	require.NoError(t, err)
	authorization.ID = ""
	authorization.Status = acme.StatusPending
	// This is an order eligibility deadline, independent of certificate
	// lifetime or the 300-second test supervisor.
	authorization.ExpiresAt = time.Now().UTC().Add(10 * time.Second)
	for _, challenge := range authorization.Challenges {
		challenge.ID = ""
		challenge.Status = acme.StatusPending
	}
	order := *f.order
	order.ID = ""
	order.Status = acme.StatusPending
	order.ExpiresAt = authorization.ExpiresAt
	order.AuthorizationIDs = nil
	require.NoError(t, f.db.CreateBoundOrder(ctx, &order, []*acme.Authorization{authorization}))
	authorization.Status = acme.StatusValid
	require.NoError(t, f.db.UpdateValidatedAuthorization(ctx, authorization))
	require.NoError(t, order.UpdateStatus(ctx, f.db))
	require.Equal(t, acme.StatusReady, order.Status)
	f.public.location = strings.TrimSuffix(f.public.location, path.Base(f.public.location)) + order.ID
	f.binding.OrderID = order.ID
	f.order = &order
}

func waitPastACMEExpiry(t *testing.T, expiry time.Time) {
	t.Helper()
	timer := time.NewTimer(time.Until(expiry) + 50*time.Millisecond)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-t.Context().Done():
		t.Fatal(t.Context().Err())
	}
}

// expiryResponseStatus forwards every request to the real TLS server.
type expiryResponseStatus struct {
	http.RoundTripper
	status atomic.Int32
}

func (r *expiryResponseStatus) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := r.RoundTripper.RoundTrip(request)
	if response != nil {
		r.status.Store(int32(response.StatusCode))
	}
	return response, err
}

func TestBoundACMERecoveryExpiry(t *testing.T) {
	for _, late := range []bool{false, true} {
		name := "signed-before-expiry"
		if late {
			name = "signed-after-expiry"
		}
		t.Run(name, func(t *testing.T) {
			f := newPreparedACMEFixture(t, decision.Allow, decision.Allow)
			f.expiringOrder(t)
			f.interruptResult = errors.New("test interruption before ACME result write")
			if late {
				f.afterBegin = func() { waitPastACMEExpiry(t, f.order.ExpiresAt) }
			} else {
				f.checkResult = func(input acme.ClassicLocalSignedResult) {
					at, err := input.RegistryResult.ResultTime(f.binding, input.CSRHash, input.IssuerFingerprint, input.Serial, input.ChainDER)
					require.NoError(t, err)
					require.True(t, at.Before(f.order.ExpiresAt))
					waitPastACMEExpiry(t, f.order.ExpiresAt)
				}
			}
			f.sign(t, true)
			require.False(t, time.Now().Before(f.order.ExpiresAt))
			transport := &expiryResponseStatus{RoundTripper: f.public.client.client.Transport}
			require.NotNil(t, transport.RoundTripper)
			f.public.client.client.Transport = transport
			observed, err := f.public.client.GetOrderContext(t.Context(), f.public.location)
			if late {
				var problem *acme.Error
				require.ErrorAs(t, err, &problem)
				require.Equal(t, "urn:ietf:params:acme:error:orderNotReady", problem.Type)
				require.Equal(t, int32(http.StatusForbidden), transport.status.Load())
				wire, marshalErr := json.Marshal(problem)
				require.NoError(t, marshalErr)
				require.NotContains(t, string(wire), acme.ErrClassicFinalizationUncertain.Error())
				require.NotContains(t, string(wire), "acme_classic_finalization")
				retained, readErr := f.db.GetOrder(t.Context(), f.order.ID)
				require.NoError(t, readErr)
				require.Equal(t, acme.StatusProcessing, retained.Status)
				require.Empty(t, retained.CertificateID)
			} else {
				require.NoError(t, err)
				require.Equal(t, acme.StatusValid, observed.Status)
			}
			stored, err := f.db.GetClassicLocalSignedResult(t.Context(), f.order.ID)
			require.NoError(t, err)
			require.Equal(t, !late, stored.CompletedBeforeExpiry)
		})
	}
}
