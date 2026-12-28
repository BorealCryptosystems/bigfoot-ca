// Copyright 2026 Boreal Cryptosystems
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
	"math/big"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
	storage "github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"
)

type popFinalizationFixture struct {
	*popContextFixture
	issuer   *x509.Certificate
	signer   ed25519.PrivateKey
	decision casapi.KEMIssuanceDecision
}

func newPoPFinalizationFixture(t *testing.T, adapter *DB, owner storage.DB) *popFinalizationFixture {
	t.Helper()
	return newPoPFinalizationFixtureWithExpiry(t, adapter, owner, time.Now().UTC().Add(time.Hour))
}

func newPoPFinalizationFixtureWithExpiry(t *testing.T, adapter *DB, owner storage.DB, expires time.Time) *popFinalizationFixture {
	t.Helper()
	f := newPoPContextFixtureWithExpiry(t, adapter, owner, expires)
	public, signer, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	t.Cleanup(func() { clear(signer) })
	now := time.Now().UTC().Truncate(time.Second)
	root := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "PoP storage test issuer"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, root, root, public, signer)
	require.NoError(t, err)
	issuer, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	decision := testPoPDecision()
	decision.Serial = "2"
	decision.IssuerFingerprint = sha256.Sum256(issuer.Raw)
	return &popFinalizationFixture{
		popContextFixture: f,
		issuer:            issuer,
		signer:            signer,
		decision:          decision,
	}
}

type popFinalizationCase struct {
	fixture     *popFinalizationFixture
	name        string
	token       string
	account     string
	provisioner string
	chain       []*x509.Certificate
	before      popContextSnapshot
}

func (f *popFinalizationFixture) prepare(t *testing.T, name string) *popFinalizationCase {
	t.Helper()
	f.reset(t)
	c := &popFinalizationCase{
		fixture: f, name: name, account: f.account.ID, provisioner: f.order.ProvisionerID,
	}
	ctx := casapi.WithKEMIssuanceDecision(t.Context(), f.decision)
	_, err := f.invoke(ctx, f.proof, f.account)
	require.NoError(t, err)
	authz, err := f.adapter.GetAuthorization(ctx, f.order.AuthorizationIDs[0])
	require.NoError(t, err)
	require.Len(t, authz.Challenges, 1)
	challenge := *authz.Challenges[0]
	challenge.AuthorizationID = authz.ID
	challenge.Status = acme.StatusValid
	require.NoError(t, f.adapter.UpdateChallenge(ctx, &challenge))
	if name != "refresh" {
		c.token, err = f.adapter.BeginPoPFinalizer(ctx, f.order.ID)
		require.NoError(t, err)
		t.Cleanup(func() { f.adapter.EndPoPFinalizer(f.order.ID, c.token) })
	}
	if name != "refresh" && name != "reserve" {
		_, err = f.adapter.ReservePoPOrder(ctx, c.account, c.provisioner, f.order.ID, c.token)
		require.NoError(t, err)
	}
	if name == "signed" || name == "stored" || name == "publish" {
		require.NoError(t, f.adapter.ClaimPoPSigning(ctx, c.account, c.provisioner, f.order.ID, c.token))
		// The signer and authority store are real. Fault injection starts only
		// after the predecessors of the storage boundary under test complete.
		public, err := mlkem.ParseSPKI(f.order.PoP.SubjectSPKI)
		require.NoError(t, err)
		now := time.Now().UTC().Truncate(time.Second)
		template := &x509.Certificate{
			SerialNumber: big.NewInt(2),
			DNSNames:     []string{"context.example.test"},
			NotBefore:    now.Add(-time.Minute),
			NotAfter:     now.Add(12 * time.Hour),
			KeyUsage:     x509.KeyUsageKeyEncipherment,
		}
		der, err := composite.CreateKEMSubjectCertificateFromIssuer(template, f.issuer.Raw, public, f.signer,
			composite.DERLimits{MaxBytes: 64 << 10, MaxDepth: 32, MaxElements: 10000})
		require.NoError(t, err)
		leaf, err := x509.ParseCertificate(der)
		require.NoError(t, err)
		c.chain = []*x509.Certificate{leaf, f.issuer}
		if name == "stored" || name == "publish" {
			require.NoError(t, f.adapter.StageSignedPoPOrder(ctx, c.account, c.provisioner, f.order.ID, c.token, c.chain))
			auth, err := authoritydb.New(&authoritydb.Config{
				Type:       "bbolt",
				DataSource: filepath.Join(t.TempDir(), "authority.db"),
			})
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, auth.Shutdown()) })
			require.NoError(t, auth.(*authoritydb.DB).StoreCertificate(leaf))
			actual, err := auth.GetCertificate(leaf.SerialNumber.String())
			require.NoError(t, err)
			require.Equal(t, leaf.Raw, actual.Raw)
		}
		if name == "publish" {
			require.NoError(t, f.adapter.StageStoredPoPOrder(ctx, c.account, c.provisioner, f.order.ID, c.token, c.chain))
		}
	}
	c.before = snapshotPoPContext(t, f.owner)
	return c
}

func (c *popFinalizationCase) invoke(ctx context.Context) error {
	f := c.fixture
	switch c.name {
	case "refresh":
		_, err := f.adapter.RefreshPoPOrder(ctx, c.account, c.provisioner, f.order.ID)
		return err
	case "reserve":
		_, err := f.adapter.ReservePoPOrder(ctx, c.account, c.provisioner, f.order.ID, c.token)
		return err
	case "claim":
		return f.adapter.ClaimPoPSigning(ctx, c.account, c.provisioner, f.order.ID, c.token)
	case "abort":
		return f.adapter.AbortPoPOrder(ctx, c.account, c.provisioner, f.order.ID, c.token)
	case "signed":
		return f.adapter.StageSignedPoPOrder(ctx, c.account, c.provisioner, f.order.ID, c.token, c.chain)
	case "stored":
		return f.adapter.StageStoredPoPOrder(ctx, c.account, c.provisioner, f.order.ID, c.token, c.chain)
	case "publish":
		_, err := f.adapter.PublishPoPCertificate(ctx, c.account, c.provisioner, f.order.ID, c.token, &acme.Certificate{
			AccountID: c.account, OrderID: f.order.ID, Leaf: c.chain[0], Intermediates: c.chain[1:],
		})
		return err
	default:
		panic("unknown finalization fixture")
	}
}

func (c *popFinalizationCase) verify(t *testing.T, committed bool) {
	t.Helper()
	f := c.fixture
	if !committed || c.name == "refresh" {
		current := snapshotPoPContext(t, f.owner)
		for table, before := range c.before {
			// List does not promise row order. Compare the entire keyed set,
			// without dumping verifier or account records into assertion output.
			if len(before) != len(current[table]) {
				t.Fatalf("table %s changed length", table)
			}
			byKey := make(map[string]*database.Entry, len(current[table]))
			for _, entry := range current[table] {
				if _, duplicate := byKey[string(entry.Key)]; duplicate {
					t.Fatalf("table %s contains duplicate keys", table)
				}
				byKey[string(entry.Key)] = entry
			}
			for _, entry := range before {
				actual, exists := byKey[string(entry.Key)]
				if !exists || !bytes.Equal(actual.Bucket, entry.Bucket) || !bytes.Equal(actual.Value, entry.Value) {
					t.Fatalf("table %s changed a stored record", table)
				}
			}
		}
		return
	}
	observer := &DB{db: f.owner, popCapacity: f.adapter.popCapacity, popOrderBytes: f.adapter.popOrderBytes}
	order, err := observer.getPoPDBOrder(t.Context(), f.order.ID)
	require.NoError(t, err)
	wantStatus := acme.StatusProcessing
	if c.name == "abort" {
		wantStatus = acme.StatusInvalid
	} else if c.name == "publish" {
		wantStatus = acme.StatusValid
	}
	require.Equal(t, wantStatus, order.Status)
	index, err := observer.readPoPCapacityIndex()
	require.NoError(t, err)
	_, active := index.Members[order.ID]
	require.Equal(t, c.name != "abort" && c.name != "publish", active)
	trace, err := observer.readPoPTrace(order.ID)
	if c.name == "abort" || c.name == "publish" {
		require.True(t, storage.IsErrNotFound(err), "terminal trace retained")
		_, err = f.owner.Get(popActiveTable, popSlotKey(0))
		require.True(t, storage.IsErrNotFound(err), "terminal slot retained")
		if c.name == "publish" {
			certificate, err := observer.GetCertificate(t.Context(), order.CertificateID)
			require.NoError(t, err)
			require.Equal(t, c.chain[0].Raw, certificate.Leaf.Raw)
			require.Len(t, certificate.Intermediates, len(c.chain)-1)
			require.Equal(t, c.chain[1].Raw, certificate.Intermediates[0].Raw)
		}
		return
	}
	require.NoError(t, err)
	require.Equal(t, f.decision, trace.Decision)
	require.Equal(t, c.token, trace.FinalizerID)
	wantPhase := map[string]popTracePhase{
		"reserve": popTraceReserved, "claim": popTraceEngaged, "signed": popTraceSigned, "stored": popTraceStored,
	}[c.name]
	require.Equal(t, wantPhase, trace.Phase)
	if c.name == "signed" || c.name == "stored" {
		chain, err := observer.readPoPSignedChain(order.ID, trace, order)
		require.NoError(t, err)
		require.Len(t, chain, len(c.chain))
		for i := range chain {
			require.True(t, bytes.Equal(chain[i].Raw, c.chain[i].Raw), "exact signed result changed")
		}
	}
}
