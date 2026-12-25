// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/google/uuid"
)

func clock() time.Time { return time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC) }

type issuer struct {
	key  *ecdsa.PrivateKey
	cert *x509.Certificate
	path Path
}

func ca(t *testing.T, name string, key *ecdsa.PrivateKey, parent *issuer, serial int64) issuer {
	t.Helper()
	template := &x509.Certificate{
		Subject: pkix.Name{CommonName: name}, SerialNumber: big.NewInt(serial),
		IsCA: true, BasicConstraintsValid: true,
		NotBefore: clock().Add(-time.Hour), NotAfter: clock().Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	p, signer := template, key
	if parent != nil {
		p, signer = parent.cert, parent.key
	}
	raw, err := x509.CreateCertificate(rand.Reader, template, p, &key.PublicKey, signer)
	must(t, err)
	cert, err := x509.ParseCertificate(raw)
	must(t, err)
	return issuer{key: key, cert: cert}
}

func primary(t *testing.T, s *Store, f fixture) issuer {
	t.Helper()
	root := ca(t, "Offline root", newKey(t), nil, 1)
	e := ca(t, "Issuing CA", f.key, &root, 2)
	pin := sha256.Sum256(root.cert.Raw)
	if err := s.PinAnchor(root.cert.Raw, digest("another root"), clock()); err == nil {
		t.Fatal("unapproved anchor")
	}
	if _, err := s.RegisterPath(uuid.New(), f.c.Site.KeyPlan, pin, [][]byte{e.cert.Raw}, clock()); err == nil {
		t.Fatal("path added trust")
	}
	must(t, s.PinAnchor(root.cert.Raw, pin, clock()))
	var err error
	e.path, err = s.RegisterPath(uuid.New(), f.c.Site.KeyPlan, pin, [][]byte{e.cert.Raw}, clock())
	must(t, err)
	return e
}

func algorithm() pkix.AlgorithmIdentifier {
	return pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}}
}

// Construct the exact TBS without calling the signer. Tests sign only
// after a winning reservation, or to prepare preexisting historical input.
func plan(t *testing.T, e issuer, serial uint64, label string) (Request, []byte) {
	t.Helper()
	spki, err := x509.MarshalPKIXPublicKey(&newKey(t).PublicKey)
	must(t, err)
	return planWithKey(t, e, serial, label, spki)
}

func planWithKey(t *testing.T, e issuer, serial uint64, label string, spki []byte) (Request, []byte) {
	t.Helper()
	template := &x509.Certificate{
		Subject:        pkix.Name{CommonName: "test.example"},
		KeyUsage:       x509.KeyUsageDigitalSignature,
		AuthorityKeyId: e.cert.SubjectKeyId,
		NotBefore:      clock().Add(-time.Minute), NotAfter: clock().Add(time.Minute),
	}
	alg, err := asn1.Marshal(algorithm())
	must(t, err)
	tbs, err := composite.MarshalUnsignedX509Template(template, e.cert.RawSubject, spki, alg, serial, derLimits())
	must(t, err)
	return Request{
		Operation: Issue, Protocol: ACME, Intent: digest("intent" + label),
		Principal: digest("principal"), Provisioner: digest("provisioner"),
		Account: digest("account"), Order: digest("order" + label),
		RequestHash: digest("request" + label), TBSHash: sha256.Sum256(tbs),
		Profile: digest("P256"), Proof: digest("proof" + label),
		Publication: digest("publication"), Revision: 1, Path: e.path,
		Serial: strconv.FormatUint(serial, 10), SPKI: spki,
	}, tbs
}

func sign(t *testing.T, e issuer, tbs []byte) []byte {
	t.Helper()
	h := sha256.Sum256(tbs)
	signature, err := ecdsa.SignASN1(rand.Reader, e.key, h[:])
	must(t, err)
	der, err := asn1.Marshal(struct {
		TBS       asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}{asn1.RawValue{FullBytes: tbs}, algorithm(), asn1.BitString{Bytes: signature, BitLength: len(signature) * 8}})
	must(t, err)
	return der
}

func TestReservation(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		e := primary(t, s, f)
		r, tbs := plan(t, e, 11, "one")
		const workers = 12
		type outcome struct {
			id  uuid.UUID
			err error
		}
		out := make(chan outcome, workers)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for range workers {
			wg.Go(func() {
				<-start
				id, err := s.Reserve(r)
				out <- outcome{id, err}
			})
		}
		close(start)
		wg.Wait()
		close(out)
		var winner uuid.UUID
		for got := range out {
			if got.err == nil {
				if winner != uuid.Nil || !validID(got.id) {
					t.Fatal("duplicate or empty reservation")
				}
				winner = got.id
			} else if got.err != ErrConflict || got.id != uuid.Nil {
				t.Fatal("unexpected losing result", got.err)
			}
		}
		if winner == uuid.Nil {
			t.Fatal("no winner")
		}
		if _, err := s.Receipt(winner); err != ErrMissing {
			t.Fatal("uncommitted receipt", err)
		}
		if _, err := s.ByIntent(ACME, r.Intent, digest("another")); err != ErrMissing {
			t.Fatal("foreign lookup")
		}
		must(t, s.Close())
		s = f.open(t)
		v, err := s.ByIntent(ACME, r.Intent, r.Principal)
		must(t, err)
		if v.ID != winner || !bytes.Equal(v.Request.SPKI, r.SPKI) {
			t.Fatal("lost reservation")
		}
		v.Request.SPKI[0] ^= 1
		changed := r
		changed.RequestHash = digest("changed")
		if _, err := s.Reserve(changed); err != ErrConflict {
			t.Fatal("intent conflict", err)
		}
		der := sign(t, e, tbs)
		bad := bytes.Clone(der)
		bad[len(bad)-1] ^= 1
		if s.Complete(winner, bad, clock()) == nil {
			t.Fatal("invalid signature")
		}
		must(t, s.Complete(winner, der, clock()))
		if err = s.Complete(winner, der, clock()); err != ErrConflict {
			t.Fatal("second receipt", err)
		}
		r2, tbs2 := plan(t, e, 12, "two")
		r2.Previous = winner
		r2.Operation = Rekey
		next, err := s.Reserve(r2)
		must(t, err)
		must(t, s.Complete(next, sign(t, e, tbs2), clock()))
		must(t, s.Close())
		s = f.open(t)
		result, err := s.Receipt(winner)
		must(t, err)
		if !bytes.Equal(result.Leaf, der) {
			t.Fatal("receipt altered")
		}
		result.Leaf[0] ^= 1
		resolved, err := s.Resolve("11", uuid.Nil)
		must(t, err)
		if resolved.ID != winner || !bytes.Equal(r.SPKI, resolved.Request.SPKI) {
			t.Fatal("index alias")
		}
		subject, err := identity.ParseSPKI(r.SPKI)
		must(t, err)
		for _, i := range []Index{ByKey(subject), ByProof(r.Proof), ByAccount(r.Account), ByPublication(r.Publication)} {
			ids, after, err := s.Entries(i, 0, 1)
			must(t, err)
			if len(ids) != 1 || ids[0] != winner || after != 1 {
				t.Fatal("missing reverse reference")
			}
		}
		ids, after, err := s.Entries(ByAccount(r.Account), 1, 1)
		must(t, err)
		if len(ids) != 1 || ids[0] != next || after != 2 {
			t.Fatal("account pagination")
		}
		ids, _, err = s.Entries(ByPredecessor(winner), 0, 2)
		must(t, err)
		if len(ids) != 1 || ids[0] != next {
			t.Fatal("predecessor index")
		}
	})
}

func TestPathContinuity(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		root := ca(t, "R", newKey(t), nil, 1)
		pin := sha256.Sum256(root.cert.Raw)
		must(t, s.PinAnchor(root.cert.Raw, pin, clock()))
		gen := uuid.New()
		reg := func(e issuer, id uuid.UUID) (Path, error) {
			ref := f.c.Site.KeyPlan
			if id != gen {
				ref = digest("different key")
			}
			return s.RegisterPath(id, ref, pin, [][]byte{e.cert.Raw}, clock())
		}
		a := ca(t, "Issuing CA", f.key, &root, 2)
		first, err := reg(a, gen)
		must(t, err)
		b := ca(t, " issuing   ca ", f.key, &root, 3)
		second, err := reg(b, gen)
		must(t, err)
		if first.Version == second.Version || first.Chain == second.Chain {
			t.Fatal("recertification collapsed")
		}
		for _, tc := range []struct {
			key  *ecdsa.PrivateKey
			id   uuid.UUID
			name string
		}{
			{f.key, gen, "distinct"}, {newKey(t), gen, "Issuing CA"}, {newKey(t), uuid.New(), "ISSUING CA"}, {f.key, uuid.New(), "other"},
		} {
			if _, err := reg(ca(t, tc.name, tc.key, &root, 5), tc.id); err != ErrConflict {
				t.Fatal("unexpected generation", err)
			}
		}
		// Same parent public key and DN with a recertified root: the child
		// certificate is unchanged and only the archived path must change.
		root2 := ca(t, "R", root.key, nil, 4)
		pin2 := sha256.Sum256(root2.cert.Raw)
		must(t, s.PinAnchor(root2.cert.Raw, pin2, clock()))
		third, err := s.RegisterPath(gen, f.c.Site.KeyPlan, pin2, [][]byte{a.cert.Raw}, clock())
		must(t, err)
		if first.Version != third.Version || first.Chain == third.Chain {
			t.Fatal("path/version confusion")
		}
		must(t, s.Close())
		s = f.open(t)
		for path, expected := range map[Path][][]byte{first: {root.cert.Raw, a.cert.Raw}, second: {root.cert.Raw, b.cert.Raw}, third: {root2.cert.Raw, a.cert.Raw}} {
			chain, err := s.LoadPath(path)
			must(t, err)
			if len(chain.DER) != 2 || !bytes.Equal(chain.DER[0], expected[0]) || !bytes.Equal(chain.DER[1], expected[1]) {
				t.Fatal("wrong history")
			}
		}
	})
}

func TestSerialRace(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		e := primary(t, s, f)
		start := make(chan struct{})
		results := make(chan error, 12)
		for i := range cap(results) {
			r, _ := plan(t, e, 99, strconv.Itoa(i))
			go func() {
				<-start
				_, err := s.Reserve(r)
				results <- err
			}()
		}
		close(start)
		winners := 0
		for range cap(results) {
			switch err := <-results; err {
			case nil:
				winners++
			case ErrConflict:
			default:
				t.Error(err)
			}
		}
		if winners != 1 {
			t.Fatalf("got %d successful operations", winners)
		}
		must(t, s.Close())
		s = f.open(t)
		v, err := s.Resolve("99", e.path.Generation)
		must(t, err)
		ids, _, err := s.Entries(ByAccount(v.Request.Account), 0, 12)
		must(t, err)
		if len(ids) != 1 || ids[0] != v.ID {
			t.Fatal("reservation index inconsistent")
		}
	})
}
