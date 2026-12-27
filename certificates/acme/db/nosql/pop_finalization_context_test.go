// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	storage "github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"
)

type popFinalizationContextKey struct{}

type popFinalizationProbe struct {
	*popContextProbe
	marker    any
	target    []byte
	readFault func() error
}

func (p *popFinalizationProbe) GetBoundedContext(ctx context.Context, table, key []byte, limit int) ([]byte, error) {
	if p.marker != nil && (ctx == nil || ctx.Value(popFinalizationContextKey{}) != p.marker) {
		return nil, errors.New("fixture request context lost")
	}
	if p.writes == 0 && bytes.Equal(table, p.target) && p.readFault != nil {
		if err := p.readFault(); err != nil {
			return database.FinishContextRead(ctx, nil, err)
		}
	}
	return p.popContextProbe.GetBoundedContext(ctx, table, key, limit)
}

func (p *popFinalizationProbe) UpdateContext(ctx context.Context, tx *database.Tx) error {
	if p.marker != nil && (ctx == nil || ctx.Value(popFinalizationContextKey{}) != p.marker) {
		return errors.New("fixture transaction context lost")
	}
	return p.popContextProbe.UpdateContext(ctx, tx)
}

func TestPoPFinalizationContextLocal(t *testing.T) {
	exercisePoPFinalizationContext(t, false)
}

func TestPoPFinalizationContextShared(t *testing.T) {
	exercisePoPFinalizationContext(t, true)
}

func exercisePoPFinalizationContext(t *testing.T, shared bool) {
	exerciseAuthorizationStores(t, shared, func(t *testing.T, adapter *DB, owner storage.DB) {
		fixture := newPoPFinalizationFixture(t, adapter, owner)
		t.Run("snapshot-row-order", func(t *testing.T) {
			c := fixture.prepare(t, "refresh")
			for _, entries := range c.before {
				slices.Reverse(entries)
			}
			c.verify(t, false)
		})
		for _, name := range []string{"refresh", "reserve", "claim", "abort", "signed", "stored", "publish"} {
			t.Run(name, func(t *testing.T) {
				outcomes := []string{"success", "read-error", "read-cancel"}
				if name != "refresh" {
					outcomes = append(outcomes, "before-error", "before-cancel", "after-error", "after-cancel", "after-error-cancel", "missing-updater")
				}
				if name == "signed" || name == "stored" || name == "publish" {
					outcomes = append(outcomes, "post-effect-context")
				}
				for _, outcome := range outcomes {
					t.Run(outcome, func(t *testing.T) {
						c := fixture.prepare(t, name)
						runPoPFinalizationOutcome(t, c, outcome)
					})
				}
				for _, refusal := range []string{"nil", "cancelled", "deadline", "foreign-account", "foreign-provisioner"} {
					t.Run(refusal, func(t *testing.T) {
						c := fixture.prepare(t, name)
						probe := &popContextProbe{DB: owner}
						adapter.db = probe
						ctx, cancel := context.WithCancel(casapi.WithKEMIssuanceDecision(t.Context(), fixture.decision))
						defer cancel()
						var want error
						switch refusal {
						case "nil":
							ctx = nil
						case "cancelled":
							cancel()
							want = context.Canceled
						case "deadline":
							var release context.CancelFunc
							ctx, release = context.WithDeadline(ctx, time.Now().Add(-time.Second))
							defer release()
							want = context.DeadlineExceeded
						case "foreign-account":
							c.account = "foreign-account"
						case "foreign-provisioner":
							c.provisioner = "foreign-provisioner"
						}
						err := c.invoke(ctx)
						require.Error(t, err)
						if want != nil {
							require.ErrorIs(t, err, want)
						}
						require.Zero(t, probe.writes)
						require.Zero(t, probe.legacy)
						c.verify(t, false)
					})
				}
			})
		}
	})
}

func runPoPFinalizationOutcome(t *testing.T, c *popFinalizationCase, outcome string) {
	t.Helper()
	f := c.fixture
	ctx, cancel := context.WithCancel(context.WithValue(
		casapi.WithKEMIssuanceDecision(t.Context(), f.decision), popFinalizationContextKey{}, c))
	defer cancel()
	probe := &popFinalizationProbe{popContextProbe: &popContextProbe{DB: f.owner}, marker: c}
	f.adapter.db = probe
	cause := errors.New("fixture storage unavailable")
	writes := 0
	committed := false
	var want error
	switch outcome {
	case "success", "post-effect-context":
		if c.name != "refresh" {
			committed, writes = true, 1
		}
		if outcome == "post-effect-context" {
			// Match the authority/ACME caller's existing explicit boundary.
			cancel()
			ctx = context.WithoutCancel(ctx)
		}
	case "read-error", "read-cancel":
		probe.target = popTraceTable
		if c.name == "refresh" || c.name == "reserve" {
			probe.target = popActiveTable
		} else if c.name == "stored" || c.name == "publish" {
			probe.target = popTraceDERTable
		}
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
	case "before-error", "before-cancel":
		writes, want = 1, cause
		if outcome == "before-cancel" {
			want = context.Canceled
		}
		probe.beforeWrite = func() error {
			if outcome == "before-cancel" {
				cancel()
			}
			return want
		}
	case "after-error", "after-cancel", "after-error-cancel":
		committed, writes, want = true, 1, cause
		if outcome == "after-cancel" {
			want = nil
			if c.name == "reserve" || c.name == "publish" {
				want = context.Canceled
			}
		}
		probe.afterWrite = func() error {
			if outcome != "after-error" {
				cancel()
			}
			if outcome == "after-cancel" {
				return nil
			}
			return cause
		}
	case "missing-updater":
		want = database.ErrOpNotSupported
		f.adapter.db = &popContextReadOnly{DB: f.owner, probe: probe.popContextProbe}
	}
	err := c.invoke(ctx)
	if want == nil {
		require.NoError(t, err)
	} else {
		require.ErrorIs(t, err, want)
	}
	if outcome == "after-error-cancel" {
		require.ErrorIs(t, err, context.Canceled)
	}
	require.Equal(t, writes, probe.writes, "unexpected write or replay")
	require.Zero(t, probe.legacy, "legacy storage capability used")
	c.verify(t, committed)
}

func TestPoPAdminRevisionContextLocal(t *testing.T) {
	exercisePoPAdminRevisionContext(t, false)
}

func TestPoPAdminRevisionContextShared(t *testing.T) {
	exercisePoPAdminRevisionContext(t, true)
}

func exercisePoPAdminRevisionContext(t *testing.T, shared bool) {
	exerciseAuthorizationStores(t, shared, func(t *testing.T, adapter *DB, owner storage.DB) {
		creationStore := adapter
		if shared {
			// Managed profile creation requires an exclusive administration
			// owner. Exercise this reader with an actual record produced by
			// that supported path, without forging a SQL ownership capability.
			creationStore = newEABAccountTestDB(t)
		}
		trace := newAdminPoPRevision(t, creationStore)
		if shared {
			table := []byte("provisioners")
			key := []byte(trace.ProvisionerID)
			raw, err := creationStore.getBoundedContext(t.Context(), table, key, maxClassicSQLAccountRecordBytes)
			require.NoError(t, err)
			require.NoError(t, owner.CreateTable(table))
			tx := new(database.Tx)
			tx.Cmp(table, key, nil)
			tx.Set(table, key, raw)
			require.NoError(t, owner.(database.ContextUpdater).UpdateContext(t.Context(), tx))
			t.Cleanup(func() { require.NoError(t, owner.Del(table, key)) })
		}
		for _, outcome := range []string{"success", "read-error", "read-cancel"} {
			t.Run(outcome, func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.WithValue(t.Context(), popFinalizationContextKey{}, trace))
				defer cancel()
				probe := &popFinalizationProbe{popContextProbe: &popContextProbe{DB: owner}, marker: trace, target: []byte("provisioners")}
				adapter.db = probe
				t.Cleanup(func() { adapter.db = owner })
				cause := errors.New("fixture administrative store unavailable")
				if outcome != "success" {
					probe.readFault = func() error {
						if outcome == "read-cancel" {
							cancel()
						}
						return cause
					}
				}
				tx := new(database.Tx)
				err := adapter.fencePoPRevisionContext(ctx, tx, trace)
				if outcome == "success" {
					require.NoError(t, err)
					require.Len(t, tx.Operations, 1)
					require.NoError(t, owner.(database.ContextUpdater).UpdateContext(ctx, tx))
				} else {
					require.ErrorIs(t, err, cause)
					require.Empty(t, tx.Operations)
					if outcome == "read-cancel" {
						require.ErrorIs(t, err, context.Canceled)
					}
				}
				require.Zero(t, probe.legacy)
			})
		}
	})
}
