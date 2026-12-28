// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	storage "github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

// The probe keeps the real store and intercepts one named read boundary.
type popTransitionContextKey struct{}

type popTransitionProbe struct {
	requestToken *popTransitionCase
	*popContextProbe
	target    []byte
	readFault func() error
}

func (p *popTransitionProbe) GetBoundedContext(ctx context.Context, table, key []byte, limit int) ([]byte, error) {
	if p.requestToken != nil && (ctx == nil || ctx.Value(popTransitionContextKey{}) != p.requestToken) {
		return nil, errors.New("fixture request context was lost")
	}
	if p.writes == 0 && bytes.Equal(table, p.target) && p.readFault != nil {
		if err := p.readFault(); err != nil {
			return nil, err
		}
	}
	return p.popContextProbe.GetBoundedContext(ctx, table, key, limit)
}

func (p *popTransitionProbe) UpdateContext(ctx context.Context, tx *database.Tx) error {
	if p.requestToken != nil && (ctx == nil || ctx.Value(popTransitionContextKey{}) != p.requestToken) {
		return errors.New("fixture transaction context was lost")
	}
	return p.popContextProbe.UpdateContext(ctx, tx)
}

type popTransitionCase struct {
	fixture       *popContextFixture
	name          string
	authorization *acme.Authorization
	challenge     *acme.Challenge
	before        popContextSnapshot
	trace         *popTrace
}

func preparePoPTransitionCase(t *testing.T, f *popContextFixture, name string) *popTransitionCase {
	t.Helper()
	f.reset(t)
	authorization, err := f.adapter.GetAuthorization(t.Context(), f.order.AuthorizationIDs[0])
	if err != nil || len(authorization.Challenges) != 1 {
		t.Fatal("identifier fixture unavailable")
	}
	challenge := *authorization.Challenges[0]
	challenge.AuthorizationID = authorization.ID
	if name == "identifier-valid" || name == "authorization-reserved" || name == "authorization-engaged" {
		if _, err := f.invoke(t.Context(), f.proof, f.account); err != nil {
			t.Fatal(err)
		}
	}
	var trace *popTrace
	if name == "authorization-reserved" || name == "authorization-engaged" {
		challenge.Status = acme.StatusValid
		if err := f.adapter.UpdateChallenge(t.Context(), &challenge); err != nil {
			t.Fatal(err)
		}
		token, err := f.adapter.BeginPoPFinalizer(t.Context(), f.order.ID)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.adapter.EndPoPFinalizer(f.order.ID, token) })
		ctx := casapi.WithKEMIssuanceDecision(t.Context(), testPoPDecision())
		if _, err := f.adapter.ReservePoPOrder(ctx, f.account.ID, f.order.ProvisionerID, f.order.ID, token); err != nil {
			t.Fatal(err)
		}
		if name == "authorization-engaged" {
			if err := f.adapter.ClaimPoPSigning(ctx, f.account.ID, f.order.ProvisionerID, f.order.ID, token); err != nil {
				t.Fatal(err)
			}
		}
		trace, err = f.adapter.readPoPTrace(f.order.ID)
		if err != nil {
			t.Fatal(err)
		}
	}
	if name == "authorization-terminal" {
		proof := append([]byte(nil), f.proof...)
		proof[0] ^= 1
		if _, err := f.invoke(t.Context(), proof, f.account); err != nil {
			t.Fatal(err)
		}
	}
	switch name {
	case "identifier-pending":
		challenge.Status = acme.StatusPending
		challenge.Error = acme.NewError(acme.ErrorConnectionType, "temporary validation failure")
	case "identifier-valid":
		challenge.Status = acme.StatusValid
		challenge.ValidatedAt = time.Now().UTC().Format(time.RFC3339)
	case "authorization-expired":
		authorization.Status = acme.StatusInvalid
	case "identifier-invalid":
		challenge.Status = acme.StatusInvalid
		challenge.Error = acme.NewError(acme.ErrorUnauthorizedType, "identifier validation failed")
	default:
		authorization.Status = acme.StatusDeactivated
	}
	return &popTransitionCase{
		fixture:       f,
		name:          name,
		authorization: authorization,
		challenge:     &challenge,
		before:        snapshotPoPContext(t, f.owner),
		trace:         trace,
	}
}

func (c *popTransitionCase) invoke(ctx context.Context) error {
	switch c.name {
	case "authorization-expired":
		return c.fixture.adapter.UpdateExpiredAuthorization(ctx, c.authorization)
	case "identifier-pending", "identifier-valid", "identifier-invalid":
		return c.fixture.adapter.UpdateChallenge(ctx, c.challenge)
	default:
		return c.fixture.adapter.UpdateAuthorization(ctx, c.authorization)
	}
}

func (c *popTransitionCase) verify(t *testing.T, committed bool) {
	t.Helper()
	f := c.fixture
	if !committed {
		current := snapshotPoPContext(t, f.owner)
		for table, entries := range c.before {
			if len(entries) != len(current[table]) {
				t.Fatal("refused transition changed table length")
			}
			for i, old := range entries {
				next := current[table][i]
				if !bytes.Equal(old.Key, next.Key) || !bytes.Equal(old.Value, next.Value) {
					t.Fatal("refused transition changed durable state")
				}
			}
		}
		return
	}
	observer := &DB{
		db:            f.owner,
		popCapacity:   f.adapter.popCapacity,
		popOrderBytes: f.adapter.popOrderBytes,
	}
	order, err := observer.getPoPDBOrder(t.Context(), f.order.ID)
	if err != nil {
		t.Fatal(err)
	}
	authorization, err := observer.getPoPDBAuthz(t.Context(), c.authorization.ID)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := observer.getPoPDBChallenge(t.Context(), f.authorization.Challenges[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	wantOrder := acme.StatusInvalid
	wantAuthz := acme.StatusDeactivated
	wantProof := acme.StatusInvalid
	switch c.name {
	case "identifier-pending":
		wantOrder, wantAuthz, wantProof = acme.StatusPending, acme.StatusPending, acme.StatusPending
	case "identifier-valid":
		wantOrder, wantAuthz, wantProof = acme.StatusReady, acme.StatusValid, acme.StatusValid
	case "identifier-invalid", "authorization-expired":
		wantAuthz = acme.StatusInvalid
	case "authorization-reserved", "authorization-engaged":
		wantProof = acme.StatusValid
	}
	if order.Status != wantOrder || authorization.Status != wantAuthz || proof.Status != wantProof {
		t.Fatal("coupled order/authorization/proof status changed")
	}
	if (len(proof.PoPVerifier) != 0) != (c.name == "identifier-pending") {
		t.Fatal("verifier lifetime changed")
	}
	if c.name == "identifier-pending" || c.name == "identifier-valid" || c.name == "identifier-invalid" {
		challenge, err := observer.getPoPDBChallenge(t.Context(), c.challenge.ID)
		if err != nil || challenge.Status != c.challenge.Status || (challenge.Error != nil) != (c.challenge.Error != nil) {
			t.Fatal("identifier result was not stored")
		}
	}
	index, err := observer.readPoPCapacityIndex()
	if err != nil {
		t.Fatal(err)
	}
	member, present := index.Members[f.order.ID]
	active := c.name == "identifier-pending" || c.name == "identifier-valid"
	incident := c.name == "authorization-engaged"
	if present != (active || incident) || member.Active != active || member.Incident != incident {
		t.Fatal("capacity disagrees with terminal outcome")
	}
	_, err = f.owner.Get(popActiveTable, popSlotKey(0))
	if active && err != nil || !active && !storage.IsErrNotFound(err) {
		t.Fatal("active slot disagrees with order")
	}
	if incident {
		trace, err := observer.readPoPTrace(f.order.ID)
		if err != nil || trace.Phase != popTraceIncident || !trace.Engaged || trace.Decision != c.trace.Decision || trace.Request != c.trace.Request {
			t.Fatal("engaged issuance identity or incident trace lost")
		}
		if index.AccountCounts[f.account.ID] != 1 {
			t.Fatal("incident quota lost")
		}
	} else if _, err := f.owner.Get(popTraceTable, []byte(f.order.ID)); !storage.IsErrNotFound(err) {
		t.Fatal("unengaged terminal trace retained")
	}
}

func popTransitionBoundary(name string) []byte {
	switch name {
	case "identifier-invalid":
		return popActiveTable
	case "authorization-pending":
		return popTraceTable
	case "authorization-reserved", "authorization-engaged":
		return popTraceTable
	case "authorization-terminal":
		return popMetadataTable
	default:
		return authzTable
	}
}

func runPoPTransitionOutcome(t *testing.T, c *popTransitionCase, outcome string) {
	t.Helper()
	f := c.fixture
	ctx, cancel := context.WithCancel(context.WithValue(t.Context(), popTransitionContextKey{}, c))
	defer cancel()
	cause := errors.New("fixture storage unavailable")
	probe := &popTransitionProbe{
		popContextProbe: &popContextProbe{DB: f.owner},
		requestToken:    c,
	}
	f.adapter.db = probe
	var want error
	committed, writes := false, 0
	switch outcome {
	case "success":
		committed, writes = true, 1
	case "before-error":
		want, writes = cause, 1
		probe.beforeWrite = func() error { return cause }
	case "before-cancel":
		want, writes = context.Canceled, 1
		probe.beforeWrite = func() error {
			cancel()
			return context.Canceled
		}
	case "after-error":
		committed, writes, want = true, 1, cause
		probe.afterWrite = func() error { return cause }
	case "after-cancel":
		committed, writes = true, 1
		probe.afterWrite = func() error {
			cancel()
			return nil
		}
	case "after-error-cancel":
		committed, writes, want = true, 1, cause
		probe.afterWrite = func() error {
			cancel()
			return cause
		}
	case "read-error", "read-cancel":
		if outcome == "read-error" {
			probe.requestToken = nil
		}
		probe.target = popTransitionBoundary(c.name)
		want = cause
		if outcome == "read-cancel" {
			want = context.Canceled
		}
		probe.readFault = func() error {
			if outcome == "read-cancel" {
				cancel()
			}
			return want
		}
	case "missing-updater":
		want = database.ErrOpNotSupported
		f.adapter.db = &popContextReadOnly{DB: f.owner, probe: probe.popContextProbe}
	}
	err := c.invoke(ctx)
	if want == nil && err != nil || want != nil && !errors.Is(err, want) {
		t.Fatalf("outcome contract changed: %v", err)
	}
	if outcome == "after-error-cancel" && !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation cause lost")
	}
	if probe.writes != writes || probe.legacy != 0 {
		t.Fatalf("writes=%d legacy=%d", probe.writes, probe.legacy)
	}
	c.verify(t, committed)
}
