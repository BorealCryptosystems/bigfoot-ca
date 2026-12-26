// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/google/uuid"
	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"
)

func replacementDigest(s string) registry.Digest { return sha256.Sum256([]byte(s)) }

// Seed a signed predecessor in an independent local registry before any
// guarded operation. The classification under test never signs a certificate.
func replacementSite(t *testing.T, key *ecdsa.PrivateKey, prior *acme.Order) (*registry.Store, *x509.Certificate, registry.Request, uuid.UUID) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	dir := filepath.Join(t.TempDir(), "site")
	issuer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Local issuing CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, issuer.Public(), issuer)
	require.NoError(t, err)
	ca, err = x509.ParseCertificate(der)
	require.NoError(t, err)
	pin := sha256.Sum256(der)
	site, err := registry.Begin(dir, registry.Bolt, replacementDigest("key"), pin)
	require.NoError(t, err)
	request, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: ca.Subject}, issuer)
	require.NoError(t, err)
	cfg, err := registry.Resume(dir, site, request, func(got registry.Site, spki, challenge []byte) error {
		if got != site || len(challenge) != 32 {
			return registry.ErrInvalid
		}
		pub, err := x509.ParsePKIXPublicKey(spki)
		if err != nil {
			return err
		}
		k, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return registry.ErrInvalid
		}
		sig, err := ecdsa.SignASN1(rand.Reader, issuer, challenge)
		if err != nil || !ecdsa.VerifyASN1(k, challenge, sig) {
			return registry.ErrInvalid
		}
		return nil
	})
	require.NoError(t, err)
	s, err := registry.Open(dir, cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	require.NoError(t, s.PinAnchor(der, pin, now))
	path, err := s.RegisterPath(uuid.New(), site.KeyPlan, pin, nil, now)
	require.NoError(t, err)
	const point = "https://crl.example.test/issuer"
	scope, err := s.RegisterCRLScope(registry.CRLScope{Owner: path, IDP: point})
	require.NoError(t, err)
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(41), DNSNames: []string{"example.test"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(30 * time.Minute),
		KeyUsage: x509.KeyUsageDigitalSignature, CRLDistributionPoints: []string{point},
	}
	raw, err := x509.CreateCertificate(rand.Reader, leaf, ca, key.Public(), issuer)
	require.NoError(t, err)
	leaf, err = x509.ParseCertificate(raw)
	require.NoError(t, err)
	head, err := s.CurrentRevision()
	require.NoError(t, err)
	r := registry.Request{
		Operation: registry.Issue, Protocol: registry.ACME, Intent: replacementDigest(prior.ID),
		Principal: replacementDigest(prior.AccountID), Account: replacementDigest(prior.AccountID),
		Provisioner: replacementDigest(prior.ProvisionerID), Order: replacementDigest(prior.ID),
		RequestHash: replacementDigest("order"), TBSHash: sha256.Sum256(leaf.RawTBSCertificate),
		Profile: replacementDigest("P256"), Proof: replacementDigest("initial proof"), Publication: scope,
		Revision: head.Number, Path: path, Serial: "41", SPKI: leaf.RawSubjectPublicKeyInfo,
	}
	id, err := s.Reserve(r)
	require.NoError(t, err)
	require.NoError(t, s.Complete(id, raw, now))
	return s, leaf, r, id
}

func readyReplacement(t *testing.T, db *DB, account *acme.Account, a *registry.Assignment, ari string) *acme.Order {
	t.Helper()
	ctx := t.Context()
	o, az := newReplacementTestOrder(account)
	o.Assignment = a
	if a != nil {
		o.InitialPolicyJSON = orderPolicyFixture(t)
	}
	o.Replaces = ari
	if ari != "" {
		require.NoError(t, db.CreateOrderReplacing(ctx, o, az, ari))
	} else if a != nil {
		require.NoError(t, db.CreateBoundOrder(ctx, o, az))
	} else {
		require.NoError(t, db.createWithAuthorizations(ctx, o, az, ""))
	}
	auth, err := db.GetAuthorization(ctx, o.AuthorizationIDs[0])
	require.NoError(t, err)
	auth.Status = acme.StatusValid
	require.NoError(t, db.UpdateValidatedAuthorization(ctx, auth))
	o.Status = acme.StatusReady
	require.NoError(t, db.UpdateOrder(ctx, o))
	got, err := db.GetOrder(ctx, o.ID)
	require.NoError(t, err)
	return got
}

// Load the historical order and serial index with the normal v3 codecs.
// No signer or storage interface is replaced by a test double.
func publishPredecessor(t *testing.T, db *DB, o *acme.Order, leaf *x509.Certificate) {
	t.Helper()
	ctx := t.Context()
	id, err := randID()
	require.NoError(t, err)
	cert, serial, err := certificateRecord(&acme.Certificate{ID: id, Leaf: leaf, AccountID: o.AccountID, OrderID: o.ID})
	require.NoError(t, err)
	for _, state := range []acme.Status{acme.StatusProcessing, acme.StatusValid} {
		old, err := db.getDBOrder(ctx, o.ID)
		require.NoError(t, err)
		next := old.clone()
		next.Status = state
		tx := new(database.Tx)
		if state == acme.StatusValid {
			next.CertificateID = id
			require.NoError(t, db.setOrderV3RetentionFromCertificate(next, &acme.Certificate{ID: id, Leaf: leaf, AccountID: o.AccountID, OrderID: o.ID}))
			raw, err := json.Marshal(cert)
			require.NoError(t, err)
			idx, err := json.Marshal(dbSerial{Serial: serial, CertificateID: id})
			require.NoError(t, err)
			tx.Set(certTable, []byte(id), raw)
			tx.Set(certBySerialTable, []byte(serial), idx)
		}
		require.NoError(t, db.transitionOrderV3Tx(tx, old, next))
		require.NoError(t, db.db.Update(tx))
	}
}

func TestReplacementClassification(t *testing.T) {
	ctx := t.Context()
	db := newEABAccountTestDB(t)
	account := newBoundAccountTestAccount(t, "provisioner")
	require.NoError(t, db.CreateAccount(ctx, account))
	p := &provisioner.ACME{ID: account.ProvisionerID, Name: "test", Type: "ACME"}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	prior := readyReplacement(t, db, account, nil, "")
	s, leaf, r, id := replacementSite(t, key, prior)
	publishPredecessor(t, db, prior, leaf)
	ari, err := acme.ARIIdentifier(leaf)
	require.NoError(t, err)
	a := orderAssignment()
	a.Authority = s.AuthorityID()
	a.Epoch = s.Epoch()
	a.Path = r.Path
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: leaf.DNSNames}, key)
	require.NoError(t, err)
	alg := decision.Algorithm{Name: "ECDSA", Curve: "P-256"}
	scope := decision.Scope{
		Protocol: decision.ACME, Generation: r.Path.Generation, Provisioner: account.ProvisionerID,
		Population: "all", Signer: alg, Subject: decision.Profile{Algorithm: alg, Usage: x509.KeyUsageDigitalSignature},
	}
	policy := decision.Policy{Scope: scope, Global: decision.Rights{Issue: decision.Allow, Renew: decision.Allow}, CertificateSigning: decision.Permitted}
	r.Serial = "42"
	r.Operation = ""
	r.Assignment = a
	originalRevision := r.Revision
	r.Revision = a.Revision.Number
	r.CSRHash = sha256.Sum256(der)
	grant := registry.Authorization{
		Original: r, Initial: policy, Current: policy,
		Facts: decision.Request{
			Scope: scope, Account: account.ID, Authorized: true, Proof: decision.OrderAndCSR,
			Key: decision.Clear, SignerKey: decision.Clear, State: decision.Active, LeafReady: true, SigningReady: true,
		},
	}
	first := readyReplacement(t, db, account, &a, "")
	grant.Original.Order = replacementDigest(first.ID)
	grant.Original.Intent = replacementDigest("first")
	grant.Original.RequestHash = orderRequestFixture(t, first, grant.Original.CSRHash)
	v, err := first.ClassifyFinalization(ctx, db, p, s, grant, der)
	require.NoError(t, err)
	require.Equal(t, registry.Issue, v.Original.Operation)
	require.Nil(t, v.Facts.Previous)
	o := readyReplacement(t, db, account, &a, ari)
	grant.Original.Order = replacementDigest(o.ID)
	grant.Original.Intent = replacementDigest("replacement")
	grant.Original.RequestHash = orderRequestFixture(t, o, grant.Original.CSRHash)
	got, err := o.ClassifyFinalization(ctx, db, p, s, grant, der)
	require.NoError(t, err)
	require.Equal(t, registry.Renew, got.Original.Operation)
	require.Equal(t, id, got.Original.Previous)
	for _, alter := range []func(*registry.Authorization){
		func(v *registry.Authorization) { v.Original.Assignment.Policy = registry.Digest{} },
		func(v *registry.Authorization) { v.Original.Order = replacementDigest(first.ID) },
		func(v *registry.Authorization) { v.Original.SPKI = nil },
		func(v *registry.Authorization) { v.Original.CSRHash = registry.Digest{} },
		func(v *registry.Authorization) { v.Facts.Account = "other" },
		func(v *registry.Authorization) { v.Facts.Scope.Provisioner = "other" },
		func(v *registry.Authorization) { v.Facts.Proof = decision.OrderAndKEM },
	} {
		bad := grant
		alter(&bad)
		_, err = o.ClassifyFinalization(ctx, db, p, s, bad, der)
		require.Error(t, err)
	}
	// Redirect a real serial to the same signed leaf carried by another
	// valid order of the same account. Neither the serial nor the account
	// can substitute for the predecessor order in the registry receipt.
	idx, err := db.db.Get(certBySerialTable, []byte(leaf.SerialNumber.String()))
	require.NoError(t, err)
	impostor := readyReplacement(t, db, account, nil, "")
	publishPredecessor(t, db, impostor, leaf)
	_, err = o.ClassifyFinalization(ctx, db, p, s, grant, der)
	require.ErrorIs(t, err, registry.ErrConflict)
	require.NoError(t, db.db.Set(certBySerialTable, []byte(leaf.SerialNumber.String()), idx))
	_, err = o.ClassifyFinalization(ctx, db, p, s, grant, der)
	require.NoError(t, err)
	wrong := *o
	wrong.InitialPolicyJSON = nil
	_, err = wrong.ClassifyFinalization(ctx, db, p, s, grant, der)
	require.ErrorIs(t, err, registry.ErrConflict)
	wrong = *o
	wrong.Replaces = "AQ.AQ"
	_, err = wrong.ClassifyFinalization(ctx, db, p, s, grant, der)
	require.Error(t, err)
	wrong = *o
	wrong.ID = first.ID
	_, err = wrong.ClassifyFinalization(ctx, db, p, s, grant, der)
	require.Error(t, err)
	altered := append([]byte(nil), der...)
	altered[len(altered)-1] ^= 1
	bad := grant
	bad.Original.CSRHash = sha256.Sum256(altered)
	_, err = o.ClassifyFinalization(ctx, db, p, s, bad, altered)
	require.Error(t, err)
	require.NoError(t, s.RecordRevocation(registry.RevocationRequest{
		Issuance: id, Authority: s.AuthorityID(), Epoch: s.Epoch(), Revision: originalRevision, At: time.Now().UTC().Truncate(time.Second),
		Reason: 3, Actor: replacementDigest("operator"), Proof: replacementDigest("revocation"),
	}))
	_, err = o.ClassifyFinalization(ctx, db, p, s, grant, der)
	require.Error(t, err)
}

func orderRequestFixture(t *testing.T, o *acme.Order, csrHash [32]byte) registry.Digest {
	t.Helper()
	binding := authority.ACMEOrderBinding{
		Assignment: *o.Assignment, OrderID: o.ID, AccountID: o.AccountID,
		ProvisionerID: o.ProvisionerID, InitialPolicyDigest: sha256.Sum256(o.InitialPolicyJSON),
	}
	digest, err := binding.RequestDigest(csrHash)
	require.NoError(t, err)
	return digest
}
