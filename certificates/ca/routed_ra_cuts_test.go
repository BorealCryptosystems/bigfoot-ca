// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build bigfoot_ra_faults

package ca

import (
	"context"
	"crypto/sha256"

	"encoding/json"
	"errors"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/racut"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ra"
	"github.com/stretchr/testify/require"
)

func TestRoutedRAInterruptions(t *testing.T) {
	cases := []struct {
		point                  racut.Point
		state                  string
		revision               uint64
		revoke, repair, rotate bool
	}{
		{point: racut.Reserved, state: "REJECTED", revision: 2},
		{point: racut.Engaged, state: "REJECTED", revision: 3},
		{point: racut.Allocated, state: "REJECTED", revision: 3},
		{point: racut.Committed, state: "REJECTED", revision: 3},
		{point: racut.Signing, state: "PENDING", revision: 2},
		{point: racut.Signed, state: "PENDING", revision: 2},
		{point: racut.Issued, state: "ISSUED", revision: 3, rotate: true},
		{point: racut.Revoking, state: "REJECTED", revision: 2, revoke: true},
		{point: racut.Revoked, state: "REVOKED", revision: 2, revoke: true, repair: true},
	}
	for _, tc := range cases {
		t.Run(string(tc.point), func(t *testing.T) {
			var armed, hit atomic.Bool
			probe := &raProbe{
				revoke: tc.revoke, repair: tc.repair, rotate: tc.rotate,
				base: func(net.Listener) context.Context {
					return racut.With(context.Background(), func(point racut.Point) error {
						if point == tc.point && armed.CompareAndSwap(true, false) {
							hit.Store(true)
							panic(http.ErrAbortHandler)
						}
						return nil
					})
				},
				arm: func(string, string, string) { armed.Store(true) },
				check: func(before, after ra.Receipt) {
					require.True(t, hit.Load(), "interruption point not reached")
					require.Equal(t, tc.state, after.State)
					require.EqualValues(t, tc.revision, after.Revision)
					require.Equal(t, before.ID, after.ID)
					require.Equal(t, before.Digest, after.Digest)
					if tc.point == racut.Revoking {
						require.Equal(t, "NOT_APPLIED", after.Rejection)
					}
					if tc.point == racut.Revoked {
						require.NotNil(t, after.CRL)
						require.Equal(t, "LISTED", after.CRL.State)
					}
				},
			}
			runRAWithProbe(t, "bbolt", true, probe)
		})
	}
}

func TestRoutedRASignerFailure(t *testing.T) {
	var armed, hit atomic.Bool
	probe := &raProbe{
		base: func(net.Listener) context.Context {
			return racut.With(context.Background(), func(point racut.Point) error {
				if point == racut.Signing && armed.CompareAndSwap(true, false) {
					hit.Store(true)
					return errors.New("injected signing failure")
				}
				return nil
			})
		},
		arm: func(string, string, string) { armed.Store(true) },
		check: func(before, after ra.Receipt) {
			require.True(t, hit.Load())
			require.Equal(t, "PENDING", after.State)
			require.Equal(t, before, after)
		},
	}
	runRAWithProbe(t, "bbolt", true, probe)
}

func TestRoutedRAProcessExit(t *testing.T) {
	type marker struct{ Directory, ID, Digest string }
	points := []racut.Point{racut.Reserved, racut.Engaged, racut.Allocated, racut.Committed, racut.Signing, racut.Signed, racut.Issued, racut.Revoking, racut.Revoked}
	if child := os.Getenv("BIGFOOT_RA_CUT_CHILD"); child != "" {
		point := racut.Point(child)
		found := false
		for _, p := range points {
			found = found || p == point
		}
		require.True(t, found)
		var armed atomic.Bool
		probe := &raProbe{
			revoke: point == racut.Revoking || point == racut.Revoked,
			base: func(net.Listener) context.Context {
				return racut.With(context.Background(), func(p racut.Point) error {
					if p == point && armed.CompareAndSwap(true, false) {
						os.Exit(93)
					}
					return nil
				})
			},
			arm: func(dir, id, digest string) {
				data, err := json.Marshal(marker{dir, id, digest})
				require.NoError(t, err)
				require.NoError(t, os.WriteFile(os.Getenv("BIGFOOT_RA_CUT_OUTPUT"), data, 0600))
				armed.Store(true)
			},
			check: func(ra.Receipt, ra.Receipt) { t.Fatal("process cut not reached") },
		}
		runRAWithProbe(t, "bbolt", true, probe)
		t.Fatal("process unexpectedly survived")
	}
	exe, err := os.Executable()
	require.NoError(t, err)
	for _, point := range points {
		t.Run(string(point), func(t *testing.T) {
			dir := t.TempDir()
			output := filepath.Join(dir, "marker.json")
			ctx, cancel := context.WithTimeout(t.Context(), 300*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, exe, "-test.run=^TestRoutedRAProcessExit$", "-test.timeout=300s")
			var env []string
			for _, v := range os.Environ() {
				name, _, _ := strings.Cut(v, "=")
				switch strings.ToUpper(name) {
				case "TMP", "TEMP", "TMPDIR", "BIGFOOT_RA_CUT_CHILD", "BIGFOOT_RA_CUT_OUTPUT":
				default:
					env = append(env, v)
				}
			}
			cmd.Env = append(env, "BIGFOOT_RA_CUT_CHILD="+string(point), "BIGFOOT_RA_CUT_OUTPUT="+output, "TMP="+dir, "TEMP="+dir, "TMPDIR="+dir)
			raw, err := cmd.CombinedOutput()
			var exited *exec.ExitError
			require.ErrorAs(t, err, &exited, "%s", raw)
			require.Equal(t, 93, exited.ExitCode(), "%s", raw)
			data, err := os.ReadFile(output)
			require.NoError(t, err)
			var m marker
			require.NoError(t, json.Unmarshal(data, &m))
			relative, err := filepath.Rel(dir, m.Directory)
			require.NoError(t, err)
			if !filepath.IsLocal(relative) {
				// Some Windows environments retain the original temporary
				// root. Confine the fallback to this child's test directory.
				relative, err = filepath.Rel(os.TempDir(), m.Directory)
				require.NoError(t, err)
				require.True(t, filepath.IsLocal(relative))
				component, _, _ := strings.Cut(relative, string(filepath.Separator))
				require.True(t, strings.HasPrefix(component, "TestRoutedRAProcessExit"))
				childRoot := filepath.Join(os.TempDir(), component)
				require.NotEqual(t, filepath.Dir(dir), childRoot)
				t.Cleanup(func() { require.NoError(t, os.RemoveAll(childRoot)) })
			}

			store, err := db.OpenForRole(&db.Config{Type: "bbolt", DataSource: filepath.Join(m.Directory, "authority.db")})
			require.NoError(t, err)
			t.Cleanup(func() { _ = store.Close() })
			key := []byte("ra1:o:" + m.ID)
			record, err := store.GetBounded(authorityRoleTable, key, ra.MaxReceipt)
			require.NoError(t, err)
			var state struct {
				Receipt ra.Receipt
				Phase   string
			}
			require.NoError(t, json.Unmarshal(record, &state))
			require.Equal(t, m.ID, state.Receipt.ID)
			require.Equal(t, m.Digest, state.Receipt.Digest)
			require.Equal(t, "PENDING", state.Receipt.State)
			expected := "engaged"
			if point == racut.Reserved {
				expected = "reserved"
			}
			require.Equal(t, expected, state.Phase)
			witness, err := nosql.New(nosql.BBoltDriver, filepath.Join(m.Directory, "witness.db"),
				nosql.WithFileOptions(database.FileOptions{
					ReadOnly:     true,
					ExistingOnly: true,
					LockTimeout:  time.Second,
				}))
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, witness.Close()) })
			snapshot, ok := witness.(database.AtomicStore)
			require.True(t, ok, "witness driver must support atomic reads")
			expectedFingerprint := ra.Fingerprint(record)
			limits := database.TransactionLimits{
				MaxKeyBytes:   len(key),
				MaxValueBytes: len(expectedFingerprint),
			}
			verifyWitness := func() {
				t.Helper()
				require.NoError(t, snapshot.View(t.Context(), limits, func(tx database.ReadTransaction) error {
					fingerprint, err := tx.Get(authorityRoleTable, key)
					if err != nil {
						return err
					}
					require.Equal(t, expectedFingerprint, string(fingerprint))
					return nil
				}))
			}
			verifyWitness()
			// Inspection after the stopped process cannot mutate its evidence.
			require.ErrorIs(t, snapshot.Modify(t.Context(), limits, func(tx database.WriteTransaction) error {
				return tx.Set(authorityRoleTable, key, []byte("changed"))
			}), database.ErrTransactionReadOnly)
			verifyWitness()
			require.NoError(t, store.Close())
		})
	}
}

func TestRoutedRALiveErrors(t *testing.T) {
	for _, point := range []racut.Point{racut.Engaged, racut.Allocated, racut.Committed, racut.Revoking, racut.Revoked} {
		t.Run(string(point), func(t *testing.T) {
			var armed, hit atomic.Bool
			var current *CA
			revoke := point == racut.Revoking || point == racut.Revoked
			status := http.StatusForbidden
			if point == racut.Revoked {
				status = http.StatusOK
			}
			probe := &raProbe{
				revoke: revoke, liveStatus: status,
				bind: func(c *CA) { current = c },
				base: func(net.Listener) context.Context {
					return racut.With(context.Background(), func(p racut.Point) error {
						if p == point && armed.CompareAndSwap(true, false) {
							hit.Store(true)
							return errors.New("injected operation failure")
						}
						return nil
					})
				},
				arm: func(string, string, string) { armed.Store(true) },
				check: func(_, after ra.Receipt) {
					require.True(t, hit.Load())
					if point == racut.Revoked {
						require.Equal(t, "REVOKED", after.State)
						require.EqualValues(t, 2, after.Revision)
						checkOtherRevocationProof(t, current, after)
					} else {
						require.Equal(t, "REJECTED", after.State)
						expected := "NOT_SIGNED"
						revision := 3
						if revoke {
							expected = "NOT_APPLIED"
							revision = 2
						}
						require.Equal(t, expected, after.Rejection)
						require.EqualValues(t, revision, after.Revision)
					}
				},
			}
			runRAWithProbe(t, "bbolt", true, probe)
		})
	}
}

func checkOtherRevocationProof(t *testing.T, ca *CA, receipt ra.Receipt) {
	t.Helper()
	raw, err := ca.auth.GetDatabase().(*db.DB).GetBounded(authorityRoleTable, []byte("ra1:o:"+receipt.ID), ra.MaxReceipt)
	require.NoError(t, err)
	var record struct {
		Routed struct {
			Binding    authority.RABinding `json:"issuance"`
			Revocation struct {
				Leaf, Actor registry.Digest
				Reason      int
				At          time.Time
			}
		}
	}
	require.NoError(t, json.Unmarshal(raw, &record))
	r := record.Routed.Revocation
	v := authority.RARevocation{
		Binding: record.Routed.Binding, Leaf: r.Leaf, Actor: r.Actor, Reason: r.Reason, At: r.At,
		Proof: sha256.Sum256([]byte("ra-revocation/v1\x00" + receipt.Digest)),
	}
	before, err := ca.auth.ReadRARevocation(v)
	require.NoError(t, err)
	foreign := v
	foreign.Proof = sha256.Sum256([]byte("another independently authorized mandate"))
	outcome, err := ca.auth.SettleRARevocation(foreign)
	require.NoError(t, err)
	require.Equal(t, authority.RARevocationOther, outcome)
	foreign.Leaf = sha256.Sum256([]byte("another leaf"))
	_, err = ca.auth.SettleRARevocation(foreign)
	require.Error(t, err)
	after, err := ca.auth.ReadRARevocation(v)
	require.NoError(t, err)
	require.Equal(t, before, after)
}
