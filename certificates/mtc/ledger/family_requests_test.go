// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger_test

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"
)

func familyRequestRef() ledger.ACMEOrderRef {
	return ledger.ACMEOrderRef{
		Origin:        "oid/1.3.6.1.4.1.1.2.3.0.1",
		RequestID:     [32]byte{11},
		CSRHash:       [32]byte{12},
		OrderID:       "order",
		AccountID:     "account",
		ProvisionerID: "provisioner",
	}
}

func TestNoSQLFamilyRequestOrigin(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			x := newRotationFixture(t, driver)
			ref := familyRequestRef()
			_, found, err := x.family.RequestLog(t.Context(), ref.RequestID)
			require.NoError(t, err)
			require.False(t, found, "a miss must not select the current log")
			one, err := x.family.Journal(t.Context(), 1, 65535, 65535)
			require.NoError(t, err)
			require.NoError(t, one.BindACMEOrder(ref, 1))
			require.NoError(t, one.BindACMEOrder(ref, 1))
			x.publish(t, 1, x.append(t, 1))
			x.rotate(t, 1)
			require.NoError(t, one.BindACMEOrder(ref, 1), "existing binding is only observed")
			require.NoError(t, one.ForgetACMEOrder(ref))
			x.reopen(t)
			number, found, err := x.family.RequestLog(t.Context(), ref.RequestID)
			require.NoError(t, err)
			require.True(t, found)
			require.Equal(t, uint16(1), number)
			two, err := x.family.Journal(t.Context(), 2, 65535, 65535)
			require.NoError(t, err)
			moved := ref
			moved.Origin = "oid/1.3.6.1.4.1.1.2.3.0.2"
			require.ErrorIs(t, two.BindACMEOrder(moved, 1), ledger.ErrConflict)
			_, found, err = two.ACMEOrderByRequestID(ref.RequestID)
			require.NoError(t, err)
			require.False(t, found)
			old, err := x.family.Journal(t.Context(), 1, 65535, 65535)
			require.NoError(t, err)
			ref.RequestID[0]++
			require.ErrorIs(t, old.BindACMEOrder(ref, 1), ledger.ErrClosedJournal)
			ref.Origin = "oid/1.3.6.1.4.1.1.2.3.0.2"
			require.NoError(t, two.BindACMEOrder(ref, 1))
			number, found, err = x.family.RequestLog(t.Context(), ref.RequestID)
			require.NoError(t, err)
			require.True(t, found)
			require.Equal(t, uint16(2), number)
		})
	}
}

func TestNoSQLFamilyRequestRefusals(t *testing.T) {
	x := newRotationFixture(t, "bbolt")
	ref := familyRequestRef()
	j, err := x.family.Journal(t.Context(), 1, 65535, 65535)
	require.NoError(t, err)
	require.NoError(t, j.BindACMEOrder(ref, 1))
	require.NoError(t, j.ForgetACMEOrder(ref))
	for _, field := range []string{"csr", "order", "account", "provisioner"} {
		t.Run(field, func(t *testing.T) {
			other := ref
			switch field {
			case "csr":
				other.CSRHash[0]++
			case "order":
				other.OrderID = "other"
			case "account":
				other.AccountID = "other"
			case "provisioner":
				other.ProvisionerID = "other"
			}
			require.ErrorIs(t, j.BindACMEOrder(other, 1), ledger.ErrConflict)
		})
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	_, _, err = x.family.RequestLog(canceled, ref.RequestID)
	require.ErrorIs(t, err, context.Canceled)
	_, _, err = x.family.RequestLog(t.Context(), [32]byte{})
	require.ErrorIs(t, err, ledger.ErrCorrupt)
	table := []byte("mtc_family_requests")
	original, err := x.owner.Get(table, ref.RequestID[:])
	require.NoError(t, err)
	for _, kind := range []string{"version", "zero", "future", "digest", "oversize"} {
		t.Run(kind, func(t *testing.T) {
			damaged := append([]byte(nil), original...)
			switch kind {
			case "version":
				damaged[0]++
			case "zero":
				damaged[2] = 0
			case "future":
				damaged[2] = 2
			case "digest":
				clear(damaged[3:])
			case "oversize":
				damaged = append(damaged, 0)
			}
			require.NoError(t, x.owner.Set(table, ref.RequestID[:], damaged))
			_, _, err := x.family.RequestLog(t.Context(), ref.RequestID)
			require.Error(t, err)
			require.NoError(t, x.owner.Set(table, ref.RequestID[:], original))
		})
	}
	require.NoError(t, j.BindACMEOrder(ref, 1))
	require.NoError(t, x.owner.Del(table, ref.RequestID[:]))
	require.ErrorIs(t, j.BindACMEOrder(ref, 1), ledger.ErrCorrupt, "a missing index must not be reconstructed implicitly")
}

func TestNoSQLFamilyRequestCommitFailure(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		for _, after := range []bool{false, true} {
			t.Run(driver+map[bool]string{false: "/before", true: "/after"}[after], func(t *testing.T) {
				x := newRotationFixture(t, driver)
				probe := &rotationCommitFault{DB: x.owner, active: true, after: after}
				family, err := ledger.OpenLocalNoSQLFamily(t.Context(), probe, x.config)
				require.NoError(t, err)
				j, err := family.Journal(t.Context(), 1, 65535, 65535)
				require.NoError(t, err)
				ref := familyRequestRef()
				require.ErrorIs(t, j.BindACMEOrder(ref, 1), ledger.ErrUncertain)
				require.Equal(t, 1, probe.calls)
				number, found, err := family.RequestLog(t.Context(), ref.RequestID)
				require.NoError(t, err)
				require.Equal(t, after, found)
				if after {
					require.Equal(t, uint16(1), number)
				}
				stored, found, err := j.ACMEOrderByRequestID(ref.RequestID)
				require.NoError(t, err)
				require.Equal(t, after, found)
				if after {
					require.Equal(t, ref, stored)
				}
				require.Equal(t, 1, probe.calls, "observation must not repeat the uncertain write")
			})
		}
	}
}

func TestNoSQLFamilyRequestConcurrent(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			x := newRotationFixture(t, driver)
			j, err := x.family.Journal(t.Context(), 1, 65535, 65535)
			require.NoError(t, err)
			var wg sync.WaitGroup
			results := make(chan error, 6)
			for i := range 6 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					ref := familyRequestRef()
					ref.CSRHash[0] = byte(i + 1)
					results <- j.BindACMEOrder(ref, 1)
				}()
			}
			wg.Wait()
			close(results)
			successes := 0
			for err := range results {
				if err == nil {
					successes++
				} else {
					require.True(t, errors.Is(err, ledger.ErrConflict) || errors.Is(err, ledger.ErrLimit) ||
						errors.Is(err, database.ErrCompareFailed) || errors.Is(err, database.ErrTransactionConflict), "%v", err)
				}
			}
			require.Equal(t, 1, successes)
			refs, err := j.ACMEOrdersAfter([32]byte{}, 8)
			require.NoError(t, err)
			require.Len(t, refs, 1)
			require.NoError(t, j.BindACMEOrder(refs[0], 1))
		})
	}
}

func TestNoSQLFamilyRequestRotationRace(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			x := newRotationFixture(t, driver)
			x.publish(t, 1, x.append(t, 1))
			probe := &familyCommitProbe{DB: x.owner}
			family, err := ledger.OpenLocalNoSQLFamily(t.Context(), probe, x.config)
			require.NoError(t, err)
			j, err := family.Journal(t.Context(), 1, 65535, 65535)
			require.NoError(t, err)
			probe.before = func() { require.Equal(t, uint16(2), x.rotate(t, 1)) }
			ref := familyRequestRef()
			err = j.BindACMEOrder(ref, 1)
			require.True(t, errors.Is(err, database.ErrCompareFailed) ||
				errors.Is(err, database.ErrTransactionConflict), "%v", err)
			_, found, err := family.RequestLog(t.Context(), ref.RequestID)
			require.NoError(t, err)
			require.False(t, found)
			_, found, err = j.ACMEOrderByRequestID(ref.RequestID)
			require.NoError(t, err)
			require.False(t, found)
			_, current, err := family.Current(t.Context())
			require.NoError(t, err)
			require.Equal(t, uint16(2), current)
		})
	}
}

func TestNoSQLFamilyRequestSingleJournalContract(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			owner, _ := newDomainStore(t, driver)
			j, err := ledger.OpenLocalNoSQLJournal(owner, "example.test", 16, 65535, 65535)
			require.NoError(t, err)
			ref := familyRequestRef()
			ref.Origin = ""
			require.NoError(t, j.BindACMEOrder(ref, 1))
			require.NoError(t, j.BindACMEOrder(ref, 1))
			other := ref
			other.AccountID = "foreign"
			require.ErrorIs(t, j.BindACMEOrder(other, 1), ledger.ErrConflict)
			other = ref
			other.RequestID[0]++
			require.ErrorIs(t, j.BindACMEOrder(other, 1), ledger.ErrLimit)
			require.NoError(t, j.ForgetACMEOrder(ref))
			require.NoError(t, j.BindACMEOrder(other, 1))
			refs, err := j.ACMEOrdersAfter([32]byte{}, 8)
			require.NoError(t, err)
			require.Equal(t, []ledger.ACMEOrderRef{other}, refs)
		})
	}
}
