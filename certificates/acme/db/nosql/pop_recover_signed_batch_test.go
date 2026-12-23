// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
	"github.com/smallstep/nosql"
	"github.com/stretchr/testify/require"
)

type signedBatchFixture struct {
	db        *DB
	authority *authoritydb.DB
	issuer    *x509.Certificate
	signer    ed25519.PrivateKey
	now       time.Time
	orders    []*acme.Order
	leaves    []*x509.Certificate
}

func newSignedBatchFixture(t *testing.T, driver string, capacity int) *signedBatchFixture {
	t.Helper()
	store, err := nosql.New(driver, filepath.Join(t.TempDir(), "acme.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	db, err := newMigratedACMEStore(t, store)
	require.NoError(t, err)
	require.NoError(t, db.ConfigurePoP(capacity, 1, 32<<10))
	now := time.Now().UTC().Truncate(time.Second)
	require.NoError(t, db.ReconcilePoP(t.Context(), now))
	auth, err := authoritydb.New(&authoritydb.Config{Type: "bbolt", DataSource: filepath.Join(t.TempDir(), "authority.db")})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, auth.Shutdown()) })
	public, signer, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	t.Cleanup(func() { clear(signer) })
	root := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Recovery test issuer"},
		NotBefore:    now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, root, root, public, signer)
	require.NoError(t, err)
	issuer, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return &signedBatchFixture{db: db, authority: auth.(*authoritydb.DB), issuer: issuer, signer: signer, now: now}
}

// Drive the real order, reservation and signing transitions. The test starts
// recovery only after the in-process owner has relinquished its claim.
func (f *signedBatchFixture) stage(t *testing.T, lifetime time.Duration, stored bool) {
	t.Helper()
	ctx := t.Context()
	account := &acme.Account{
		Status: acme.StatusValid, Key: newPoPAccountKey(t),
		ProvisionerID: "provisioner", ProvisionerName: "provisioner",
	}
	require.NoError(t, f.db.CreateAccount(ctx, account))
	order, auths, _ := prepareK04MaintenanceOrder(t, account.ID, f.now.Add(lifetime))
	order.PoP.AccountKeyID = poPKeyID(t, account.Key)
	proof := make([]byte, sha256.Size)
	_, err := rand.Read(proof)
	require.NoError(t, err)
	defer clear(proof)
	require.NoError(t, f.db.CreatePoPOrder(ctx, order, auths, sha256.Sum256(proof)))
	response := *auths[0].Challenges[0]
	response.AuthorizationID = auths[0].ID
	response.Status = acme.StatusValid
	require.NoError(t, f.db.UpdateChallenge(ctx, &response))
	_, err = f.db.VerifyPoPChallenge(ctx, account, auths[1].ID, auths[1].Challenges[0].ID, proof)
	require.NoError(t, err)
	token, err := f.db.BeginPoPFinalizer(ctx, order.ID)
	require.NoError(t, err)
	defer f.db.EndPoPFinalizer(order.ID, token)
	serial := big.NewInt(int64(len(f.orders) + 2))
	decision := testPoPDecision()
	decision.Serial = serial.String()
	decision.IssuerFingerprint = sha256.Sum256(f.issuer.Raw)
	ctx = casapi.WithKEMIssuanceDecision(ctx, decision)
	_, err = f.db.ReservePoPOrder(ctx, account.ID, order.ProvisionerID, order.ID, token)
	require.NoError(t, err)
	require.NoError(t, f.db.ClaimPoPSigning(ctx, account.ID, order.ProvisionerID, order.ID, token))
	pub, err := mlkem.ParseSPKI(order.PoP.SubjectSPKI)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: serial, DNSNames: []string{"example.test"},
		NotBefore: f.now.Add(-time.Minute), NotAfter: f.now.Add(12 * time.Hour),
		KeyUsage: x509.KeyUsageKeyEncipherment,
	}
	limits := composite.DERLimits{MaxBytes: 64 << 10, MaxDepth: 32, MaxElements: 10000}
	der, err := composite.CreateKEMSubjectCertificateFromIssuer(template, f.issuer.Raw, pub, f.signer, limits)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	chain := []*x509.Certificate{leaf, f.issuer}
	require.NoError(t, f.db.StageSignedPoPOrder(ctx, account.ID, order.ProvisionerID, order.ID, token, chain))
	if stored {
		require.NoError(t, f.authority.StoreCertificate(leaf))
		require.NoError(t, f.db.StageStoredPoPOrder(ctx, account.ID, order.ProvisionerID, order.ID, token, chain))
	}
	ref, err := f.db.readPoPSlot(len(f.orders))
	require.NoError(t, err)
	require.Equal(t, order.ID, ref.OrderID)
	f.orders = append(f.orders, order)
	f.leaves = append(f.leaves, leaf)
}

func (f *signedBatchFixture) check(t *testing.T, published ...int) {
	t.Helper()
	index, err := f.db.readPoPCapacityIndex()
	require.NoError(t, err)
	require.Len(t, index.Members, len(f.orders)-len(published))
	for i, order := range f.orders {
		state, err := f.db.getPoPDBOrder(t.Context(), order.ID)
		require.NoError(t, err)
		if slices.Contains(published, i) {
			require.Equal(t, acme.StatusValid, state.Status)
			require.Equal(t, "pop-"+order.ID, state.CertificateID)
			cert, err := f.db.GetCertificate(t.Context(), state.CertificateID)
			require.NoError(t, err)
			require.True(t, bytes.Equal(f.leaves[i].Raw, cert.Leaf.Raw))
			require.NotContains(t, index.Members, order.ID)
			continue
		}
		require.Equal(t, acme.StatusProcessing, state.Status)
		require.Empty(t, state.CertificateID)
		require.True(t, index.Members[order.ID].Active)
		trace, err := f.db.readPoPTrace(order.ID)
		require.NoError(t, err)
		require.Equal(t, popTraceSigned, trace.Phase)
		chain, err := f.db.readPoPSignedChain(order.ID, trace, state)
		require.NoError(t, err)
		require.True(t, bytes.Equal(f.leaves[i].Raw, chain[0].Raw))
	}
}

func TestPoPRecoverSignedBatch(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			f := newSignedBatchFixture(t, driver, 6)
			// From slot 2, the five-slot window wraps to 0 and must exclude slot 1.
			for i := range 6 {
				lifetime := 4 * time.Hour
				if i == 2 {
					lifetime = time.Hour
				}
				f.stage(t, lifetime, i == 5)
				if i == 0 || i == 1 {
					require.NoError(t, f.authority.StoreCertificate(f.leaves[i]))
				}
			}
			// Reproduce an interruption after the account status was committed
			// and before the deactivation sweep reached the order.
			inactive, err := f.db.getPoPDBAccount(t.Context(), f.orders[3].AccountID)
			require.NoError(t, err)
			inactive.Status = acme.StatusDeactivated
			raw, err := json.Marshal(inactive)
			require.NoError(t, err)
			require.NoError(t, f.db.db.Set(accountTable, []byte(inactive.ID), raw))
			var visits []int
			confirm := func(_ context.Context, provisioner string, chain []*x509.Certificate) error {
				require.Equal(t, "provisioner", provisioner)
				leaf := chain[0]
				visits = append(visits, int(leaf.SerialNumber.Int64())-2)
				stored, err := f.authority.GetCertificate(leaf.SerialNumber.String())
				if err != nil {
					return err
				}
				require.True(t, bytes.Equal(leaf.Raw, stored.Raw))
				return nil
			}
			now := f.now.Add(2 * time.Hour)
			require.Error(t, f.db.RecoverSignedPoPBatch(t.Context(), now, 0, 7, confirm))
			require.Empty(t, visits)
			err = f.db.RecoverSignedPoPBatch(t.Context(), now, 2, 5, confirm)
			require.ErrorContains(t, err, "requires incident repair")
			require.Equal(t, []int{4, 5, 0}, visits)
			f.check(t, 0, 5)
			visits = nil
			err = f.db.RecoverSignedPoPBatch(t.Context(), now, 4, 4, confirm)
			require.True(t, nosql.IsErrNotFound(err), "the failed authority read must reach the caller")
			require.Equal(t, []int{4, 1}, visits)
			f.check(t, 0, 1, 5)
			require.NoError(t, f.authority.StoreCertificate(f.leaves[4]))
			visits = nil
			require.NoError(t, f.db.RecoverSignedPoPBatch(t.Context(), now, 4, 1, confirm))
			require.Equal(t, []int{4}, visits)
			f.check(t, 0, 1, 4, 5)
		})
	}
}

func TestPoPRecoverSignedBatchStops(t *testing.T) {
	for _, scenario := range []string{"close", "cancel"} {
		t.Run(scenario, func(t *testing.T) {
			f := newSignedBatchFixture(t, "bbolt", 2)
			f.stage(t, time.Hour, false)
			f.stage(t, time.Hour, false)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			calls := 0
			stopped, stop := context.WithCancel(ctx)
			stop()
			confirm := func(context.Context, string, []*x509.Certificate) error {
				calls++
				if scenario == "close" {
					f.db.ClosePoP()
				} else {
					cancel()
				}
				return errors.New("interrupted confirmation")
			}
			require.ErrorIs(t, f.db.RecoverSignedPoPBatch(stopped, f.now, 0, 2, confirm), context.Canceled)
			require.Zero(t, calls)
			err := f.db.RecoverSignedPoPBatch(ctx, f.now, 0, 2, confirm)
			require.Error(t, err)
			require.Equal(t, 1, calls)
			if scenario == "close" {
				require.False(t, f.db.PoPReady())
			} else {
				require.ErrorIs(t, err, context.Canceled)
			}
			f.check(t)
		})
	}
}
