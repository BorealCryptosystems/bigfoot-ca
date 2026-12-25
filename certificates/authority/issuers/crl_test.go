// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package issuers

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

const testPoint = "https://publisher.example.test/crl/issuer"

// Exercise both sides of the registry's 256-entry page boundary.
const journalEntries = 257

type listFixture struct {
	catalog       *Catalog
	store         *registry.Store
	guard         *registry.Guard
	auth          registry.PublicationAuthorization
	at            time.Time
	issuer        []byte
	revokedParent []byte
}

// Guarded publication uses the registry's own clock. Establish a real
// chain spanning that clock, with a stale but non-revoking parent CRL.
func openPublisher(t *testing.T, f fixture, historical *ecdsa.PrivateKey) listFixture {
	t.Helper()
	dir, cfg := f.init(t)
	s, err := registry.Open(dir, cfg)
	must(t, err)
	t.Cleanup(func() { must(t, s.Close()) })
	at := time.Now().UTC().Truncate(time.Second)
	observed := at.Add(-2 * time.Minute)
	ca := template("offline root", 1)
	ca.NotBefore, ca.NotAfter = at.Add(-time.Hour), at.Add(time.Hour)
	root := parent{key: ec(t)}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, root.key.Public(), root.key)
	must(t, err)
	root.cert, err = x509.ParseCertificate(der)
	must(t, err)
	pin := sha256.Sum256(der)
	must(t, s.PinAnchor(der, pin, observed))
	req := f.request(t, "E1")
	req.ID = cfg.Site.Attempt
	_, err = PrepareCSR(s, req, f.source)
	must(t, err)
	sub := template("E1", 2)
	sub.NotBefore, sub.NotAfter = ca.NotBefore, ca.NotAfter
	skid := sha256.Sum256(f.spki)
	sub.SubjectKeyId = skid[:20]
	issuer := root.issue(t, f, sub)
	path, err := s.RegisterPath(req.Generation, req.KeyRef, pin, [][]byte{issuer}, observed)
	must(t, err)
	must(t, s.RecordParent(path, root.list(t, 1, observed, 0), observed, 60))
	ref, err := s.RegisterCRLScope(registry.CRLScope{Owner: path, IDP: testPoint})
	must(t, err)
	if historical != nil {
		for i := 0; i < journalEntries; i++ {
			// Descending serials and alternating present / absent reason.
			recordCatalogEntry(t, s, cfg, path, ref, issuer, historical, observed,
				uint64(journalEntries+2-i), 3*(i%2))
		}
	}
	handle, err := Open(s, path, f.source, at)
	must(t, err)
	catalog, err := NewCatalog([]*Handle{handle}, []identity.PublicKey{}, 1)
	must(t, err)
	t.Cleanup(func() { must(t, catalog.Close()) })
	if _, ready, err := catalog.Ready(path.Generation, at); err != nil || ready {
		t.Fatal("expected stale parent observation to suspend leaf issuance", err)
	}
	provider, err := catalog.ProviderID(path.Generation)
	must(t, err)
	profile, err := catalog.SignerProfile(path.Generation)
	must(t, err)
	if profile != f.source.Algorithm() || provider != f.source.Reference() {
		t.Fatal("issuer binding changed")
	}
	guard, err := registry.NewGuard([]*registry.Store{s}, 300*time.Second, 64)
	must(t, err)
	a := listAuthorization(t, s, path, ref, provider, profile)
	return listFixture{
		catalog:       catalog,
		store:         s,
		guard:         guard,
		auth:          a,
		at:            at,
		issuer:        issuer,
		revokedParent: root.list(t, 2, at, 2),
	}
}

func listAuthorization(t *testing.T, s *registry.Store, path registry.Path, ref, provider registry.Digest, profile decision.Algorithm) registry.PublicationAuthorization {
	t.Helper()
	h, err := s.CRLStatus(ref)
	must(t, err)
	num, err := h.NextNumber()
	must(t, err)
	head, err := s.CurrentRevision()
	must(t, err)
	scope := decision.Scope{
		Protocol:    decision.Publisher,
		Generation:  path.Generation,
		Signer:      profile,
		Provisioner: "crl",
		Population:  "all",
	}
	return registry.PublicationAuthorization{
		Reservation: registry.CRLReservation{
			Scope:     ref,
			Owner:     path,
			Term:      h.Term,
			Epoch:     s.Epoch(),
			Revision:  head.Number,
			Producer:  uuid.New(),
			Number:    num,
			Sequence:  h.Sequence,
			Decisions: h.Decisions,
		},
		Provider: provider,
		Facts: decision.Request{
			Scope:        scope,
			Authorized:   true,
			Proof:        decision.AuthorizedPublication,
			Intent:       decision.PublishCRL,
			State:        decision.Active,
			SigningReady: true,
			SignerKey:    decision.Clear,
		},
		Policy: decision.Policy{
			Scope:      scope,
			Global:     decision.Rights{PublishCRL: decision.Allow},
			CRLSigning: decision.Permitted,
		},
	}
}

// Populate the offline journal with a real reserved certificate before the
// guarded publisher takes ownership. The issued leaf expires before publication.
func recordCatalogEntry(t *testing.T, s *registry.Store, cfg registry.Config, path registry.Path,
	ref registry.Digest, issuer []byte, key *ecdsa.PrivateKey, at time.Time, serial uint64, reason int,
) {
	t.Helper()
	cert, err := x509.ParseCertificate(issuer)
	must(t, err)
	spki, err := x509.MarshalPKIXPublicKey(ec(t).Public())
	must(t, err)
	leaf := &x509.Certificate{
		Subject:        pkix.Name{CommonName: "expired.example.test"},
		KeyUsage:       x509.KeyUsageDigitalSignature,
		AuthorityKeyId: cert.SubjectKeyId,
		NotBefore:      at.Add(-time.Minute),
		NotAfter:       at.Add(time.Minute),
	}
	alg := pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}}
	algorithm, err := asn1.Marshal(alg)
	must(t, err)
	tbs, err := composite.MarshalUnsignedX509Template(leaf, cert.RawSubject, spki, algorithm, serial, limits())
	must(t, err)
	number := strconv.FormatUint(serial, 10)
	d := func(label string) registry.Digest { return sha256.Sum256([]byte(label + number)) }
	r := registry.Request{
		Operation:   registry.Issue,
		Protocol:    registry.ACME,
		Intent:      d("intent"),
		Principal:   d("principal"),
		Provisioner: d("provisioner"),
		Account:     d("account"),
		Order:       d("order"),
		RequestHash: d("request"),
		TBSHash:     sha256.Sum256(tbs),
		Profile:     d("profile"),
		Proof:       d("proof"),
		Publication: ref,
		Revision:    cfg.Revision,
		Path:        path,
		Serial:      number,
		SPKI:        spki,
	}
	id, err := s.Reserve(r)
	must(t, err)
	signature, err := ecdsa.SignASN1(rand.Reader, key, r.TBSHash[:])
	must(t, err)
	der, err := asn1.Marshal(struct {
		TBS       asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}{
		TBS:       asn1.RawValue{FullBytes: tbs},
		Algorithm: alg,
		Signature: asn1.BitString{Bytes: signature, BitLength: len(signature) * 8},
	})
	must(t, err)
	must(t, s.Complete(id, der, at))
	must(t, s.RecordRevocation(registry.RevocationRequest{
		Authority: cfg.Site.Authority,
		Epoch:     cfg.Epoch,
		Revision:  cfg.Revision,
		Issuance:  id,
		Reason:    reason,
		At:        at,
		Actor:     r.Principal,
		Proof:     d("revocation"),
	}))
}

func (f listFixture) check(t *testing.T, populated bool) {
	t.Helper()
	ctx := context.Background()
	end := f.at.Add(15 * time.Minute)
	r, fingerprint, err := f.catalog.SignCRL(ctx, f.guard, f.store, f.auth, f.at, end)
	must(t, err)
	a := f.auth
	a.Reservation = r
	der, err := f.guard.ReadbackCRL(f.store, a, testPoint)
	must(t, err)
	list, err := composite.VerifyIssuerCRL(f.issuer, der, testPoint, f.at)
	must(t, err)
	if fingerprint != sha256.Sum256(der) || r.TBSHash != sha256.Sum256(list.RawTBSRevocationList) ||
		!list.ThisUpdate.Equal(f.at) || !list.NextUpdate.Equal(end) || list.Number.String() != "1" {
		t.Fatal("unexpected staged list")
	}
	entries := list.RevokedCertificateEntries
	if populated {
		if len(entries) != journalEntries {
			t.Fatal("incomplete journal prefix", len(entries))
		}
		for i, entry := range entries {
			if entry.SerialNumber.String() != strconv.Itoa(journalEntries+2-i) || entry.ReasonCode != 3*(i%2) ||
				!entry.RevocationTime.Equal(f.at.Add(-2*time.Minute)) {
				t.Fatal("journal prefix changed at entry", i)
			}
		}
	} else if len(entries) != 0 {
		t.Fatal("unexpected journal entries")
	}
	if _, _, err := f.catalog.SignCRL(ctx, f.guard, f.store, f.auth, f.at, end); !errors.Is(err, registry.ErrConflict) {
		t.Fatal("repeated reservation", err)
	}
	h, err := f.store.CRLStatus(r.Scope)
	must(t, err)
	if h.Pending == nil || *h.Pending != r || h.Staged != fingerprint || h.Published != (registry.CRLProof{}) {
		t.Fatal("staging was confused with publication")
	}
	must(t, f.guard.ConfirmCRL(ctx, f.store, a, map[string][]byte{testPoint: der}))
	h, err = f.store.CRLStatus(r.Scope)
	must(t, err)
	if h.Pending != nil || h.Published.Fingerprint != fingerprint || h.Published.Covered != r.Sequence {
		t.Fatal("missing confirmed proof")
	}
}

func TestCatalogCRLSignatures(t *testing.T) {
	t.Run("ECDSA-journal", func(t *testing.T) {
		key := ec(t)
		openPublisher(t, single(t, key), key).check(t, true)
	})
	t.Run("RSA", func(t *testing.T) {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		must(t, err)
		openPublisher(t, single(t, key), nil).check(t, false)
	})
	t.Run("Ed25519", func(t *testing.T) {
		_, key, err := ed25519.GenerateKey(rand.Reader)
		must(t, err)
		openPublisher(t, single(t, key), nil).check(t, false)
	})
	t.Run("MLDSA", func(t *testing.T) {
		for _, param := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
			key, err := mldsa.GenerateKey(param)
			must(t, err)
			openPublisher(t, single(t, key), nil).check(t, false)
		}
	})
	t.Run("SLH", func(t *testing.T) {
		key, err := slhdsa.GenerateKey(rand.Reader, slhdsa.Profiles()[1])
		must(t, err)
		openPublisher(t, single(t, key), nil).check(t, false)
	})
	t.Run("Composite", func(t *testing.T) {
		openPublisher(t, pair(t, composite.MLDSA44Ed25519, false), nil).check(t, false)
	})
	t.Run("SoftKMS", func(t *testing.T) {
		openPublisher(t, pair(t, composite.MLDSA44Ed25519, true), nil).check(t, false)
	})
}

func TestCatalogCRLRefusals(t *testing.T) {
	f := openPublisher(t, single(t, ec(t)), nil)
	ctx := context.Background()
	end := f.at.Add(10 * time.Minute)
	original, err := f.store.CRLStatus(f.auth.Reservation.Scope)
	must(t, err)
	reject := func(ctx context.Context, a registry.PublicationAuthorization, from, until time.Time, want error) {
		t.Helper()
		_, hash, err := f.catalog.SignCRL(ctx, f.guard, f.store, a, from, until)
		if !errors.Is(err, want) || hash != (registry.Digest{}) {
			t.Fatalf("want %v, got %v", want, err)
		}
		got, err := f.store.CRLStatus(f.auth.Reservation.Scope)
		must(t, err)
		if got.CRLCheckpoint != original.CRLCheckpoint || got.Pending != nil || got.Change != original.Change {
			t.Fatal("refusal modified the publication journal")
		}
	}
	reject(ctx, f.auth, f.at.Add(time.Nanosecond), end, registry.ErrInvalid)
	reject(ctx, f.auth, end, end.Add(time.Hour), registry.ErrInvalid)
	reject(ctx, f.auth, f.at, f.at, registry.ErrInvalid)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	reject(cancelled, f.auth, f.at, end, context.Canceled)
	for _, tc := range []struct {
		change func(*registry.PublicationAuthorization)
		err    error
	}{
		{func(a *registry.PublicationAuthorization) { a.Reservation.TBSHash = a.Provider }, registry.ErrInvalid},
		{func(a *registry.PublicationAuthorization) { a.Reservation.Owner.Generation = uuid.New() }, ErrClosed},
		{func(a *registry.PublicationAuthorization) { a.Reservation.Owner.Version[0] ^= 1 }, ErrConflict},
		{func(a *registry.PublicationAuthorization) { a.Provider[0] ^= 1 }, ErrConflict},
		{func(a *registry.PublicationAuthorization) { a.Facts.Scope.Signer = decision.Algorithm{Name: "Ed25519"} }, ErrConflict},
		{func(a *registry.PublicationAuthorization) { a.Reservation.Number = "2" }, registry.ErrConflict},
		{func(a *registry.PublicationAuthorization) { a.Reservation.Sequence = 1 }, registry.ErrConflict},
		{func(a *registry.PublicationAuthorization) { a.Reservation.Decisions[0] ^= 1 }, registry.ErrConflict},
		{func(a *registry.PublicationAuthorization) { a.Reservation.Term++ }, registry.ErrConflict},
		{func(a *registry.PublicationAuthorization) { a.Facts.Authorized = false }, registry.ErrConflict},
	} {
		a := f.auth
		tc.change(&a)
		reject(ctx, a, f.at, end, tc.err)
	}
	must(t, f.store.RecordParent(f.auth.Reservation.Owner, f.revokedParent, f.at, 60))
	reject(ctx, f.auth, f.at, end, ErrPath)
	id := f.auth.Reservation.Owner.Generation
	must(t, f.catalog.Retire(id))
	if _, err := f.catalog.SignerProfile(id); !errors.Is(err, ErrClosed) {
		t.Fatal("profile remains available", err)
	}
	if _, err := f.catalog.ProviderID(id); !errors.Is(err, ErrClosed) {
		t.Fatal("provider remains available", err)
	}
	reject(ctx, f.auth, f.at, end, ErrClosed)
}
