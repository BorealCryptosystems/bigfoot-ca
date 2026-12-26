// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"reflect"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
	"github.com/google/uuid"
)

func inventoryLimits() InventoryLimits {
	return InventoryLimits{MaxRows: 10000, MaxBytes: 16 << 20}
}

func inventoryItem(t *testing.T, got PublicInventory, id uuid.UUID) InventoryIssuance {
	t.Helper()
	for _, item := range got.Issuances {
		if item.ID == id {
			return item
		}
	}
	t.Fatal("missing inventory item", id)
	return InventoryIssuance{}
}

func TestPublicInventoryReadOnly(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		e := primary(t, s, f)
		key, err := mldsa.GenerateKey(mldsa.MLDSA44())
		must(t, err)
		spki, err := x509.MarshalPKIXPublicKey(key.Public())
		must(t, err)
		r, tbs := planWithKey(t, e, 55, "pq subject under traditional parent", spki)
		id, err := s.Reserve(r)
		must(t, err)
		must(t, s.Complete(id, sign(t, e, tbs), clock()))
		got, err := s.Inventory(t.Context(), inventoryLimits())
		must(t, err)
		item := inventoryItem(t, got, id)
		if item.Leaf == nil || item.State != EffectIssued || item.Leaf.KeyOID != "2.16.840.1.101.3.4.3.17" ||
			item.Leaf.SignatureOID != "1.2.840.10045.4.3.2" || len(got.Paths) != 1 || len(got.Paths[0].Certificates) != 2 ||
			got.Paths[0].Certificates[0].KeyOID != "1.2.840.10045.2.1" {
			t.Fatal("lost traditional ancestry of ML-DSA subject", item, got.Paths)
		}
		material, err := identity.ParseSPKI(spki)
		must(t, err)
		if item.Leaf.Key != material.Digest() || got.Authority != f.c.Site.Authority {
			t.Fatal("wrong authority or subject material")
		}
		raw, err := json.Marshal(got)
		must(t, err)
		for _, forbidden := range []string{"Principal", "Provisioner", "Account", "KeyRef", "Proof", "RequestHash", "KeyPlan"} {
			if bytes.Contains(raw, []byte(forbidden)) {
				t.Fatal("protected attribution in public projection", forbidden)
			}
		}
		must(t, s.Close())
		before := snapshot(t, f.dir)
		offline, err := InspectInventory(t.Context(), f.dir, f.c, inventoryLimits())
		must(t, err)
		if !reflect.DeepEqual(got, offline) || before != snapshot(t, f.dir) {
			t.Fatal("offline report changed state or source bytes")
		}
		foreign := f.c
		foreign.Site.Authority = uuid.New()
		if _, err := InspectInventory(t.Context(), f.dir, foreign, inventoryLimits()); err == nil {
			t.Fatal("foreign authority accepted")
		}
		if before != snapshot(t, f.dir) {
			t.Fatal("refusal changed source bytes")
		}
	})
}

func TestPublicInventoryEffectStates(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		for _, state := range []EffectState{EffectReserved, EffectUncertain, EffectIsolated, EffectIssued, EffectRejected} {
			t.Run(string(state), func(t *testing.T) {
				f := initFixture(t, engine)
				s := f.open(t)
				e := guardIssuer(t, s, f)
				foreign := crlSecond(t, s)
				var scope Digest
				if state == EffectIsolated {
					scope = crlRegister(t, s, e, crlFirstURL)
				}
				g := guardOpen(t, s)
				r, tbs := plan(t, e, 65, string(state))
				if state == EffectIsolated {
					r.Publication = scope
				}
				id, err := s.Reserve(r)
				must(t, err)
				fp := describeGuard(t, g, s, id, guardBinding(s))
				switch state {
				case EffectUncertain:
					ticket, err := g.engage(t.Context(), fp)
					must(t, err)
					g.release(ticket)
				case EffectIsolated:
					_, err := g.Commit(t.Context(), fp, func() ([]byte, error) {
						_ = sign(t, e, tbs)
						return nil, context.DeadlineExceeded
					})
					if err != ErrUncertain {
						t.Fatal("missing uncertain outcome", err)
					}
					proof := recovery(t, g, s, id)
					proof.Isolation = &RevocationRequest{
						Authority: proof.Authority, Epoch: proof.Epoch,
						Revision: proof.Expected.Number, Issuance: id,
						At: clock(), Actor: digest("revocation officer"),
						Proof: digest("serial prohibition"), Reason: 6,
					}
					_, err = g.Reconcile(s, proof)
					must(t, err)
				case EffectIssued:
					_, err := g.Commit(t.Context(), fp, func() ([]byte, error) {
						return sign(t, e, tbs), nil
					})
					must(t, err)
				case EffectRejected:
					must(t, g.Reject(t.Context(), fp, digest("operator cancellation")))
				}
				before, err := g.Observe(s, id)
				must(t, err)
				got, err := s.Inventory(t.Context(), inventoryLimits())
				must(t, err)
				item := inventoryItem(t, got, id)
				if item.State != state || (item.Leaf != nil) != (state == EffectIssued) ||
					(item.Delivery != nil) != (state == EffectIssued) || item.Delivery != nil && *item.Delivery != DeliveryPending {
					t.Fatal("inventory invented an effect or delivery", item)
				}
				after, err := g.Observe(s, id)
				must(t, err)
				if before != after {
					t.Fatal("inventory changed durable observation")
				}
				report, err := s.InventoryReport(t.Context(),
					InventoryObservations{Schema: 1, Authority: f.c.Site.Authority.String()}, nil, clock(), inventoryLimits())
				must(t, err)
				wantUnobserved := 0
				if state == EffectIssued {
					wantUnobserved = 1
				}
				if len(report.Unobserved) != wantUnobserved {
					t.Fatal("non-issued operation listed as unobserved certificate")
				}
				var key, foreignKey Digest
				for _, path := range got.Paths {
					if path.Path == e.path {
						key = path.Certificates[0].Key
					}
					if path.Path == foreign.path {
						foreignKey = path.Certificates[0].Key
					}
				}
				if !present(key) || !present(foreignKey) || key == foreignKey {
					t.Fatal("independent paths missing from fixture")
				}
				selected, err := s.InventoryReport(t.Context(),
					InventoryObservations{Schema: 1, Authority: f.c.Site.Authority.String()}, []Digest{key}, clock(), inventoryLimits())
				must(t, err)
				wantPotential := 0
				if state == EffectUncertain || state == EffectIsolated {
					wantPotential = 1
				}
				if len(selected.PotentialDependentIssuances) != wantPotential ||
					wantPotential == 1 && selected.PotentialDependentIssuances[0] != id {
					t.Fatal("lost uncertain or isolated retirement dependency")
				}
				unrelated, err := s.InventoryReport(t.Context(),
					InventoryObservations{Schema: 1, Authority: f.c.Site.Authority.String()}, []Digest{foreignKey}, clock(), inventoryLimits())
				must(t, err)
				if len(unrelated.PotentialDependentIssuances) != 0 || len(unrelated.DependentIssuances) != 0 {
					t.Fatal("unrelated key created a dependency")
				}

			})
		}
	})
}

func TestPublicInventoryBoundsAndCorruption(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		e := primary(t, s, f)
		r, tbs := plan(t, e, 75, "bounds")
		id, err := s.Reserve(r)
		must(t, err)
		must(t, s.Complete(id, sign(t, e, tbs), clock()))
		for _, limits := range []InventoryLimits{{MaxRows: 1, MaxBytes: 1 << 20}, {MaxRows: 10000, MaxBytes: 1}} {
			got, err := s.Inventory(t.Context(), limits)
			if !errors.Is(err, ErrInventoryLimit) || !reflect.DeepEqual(got, PublicInventory{}) {
				t.Fatal("limit failed or returned partial success", err)
			}
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := s.Inventory(ctx, inventoryLimits()); !errors.Is(err, context.Canceled) {
			t.Fatal("lost cancellation", err)
		}
		if _, err := s.Inventory(t.Context(), InventoryLimits{}); err != ErrInvalid {
			t.Fatal("accepted missing bounds", err)
		}
		if _, err := InspectInventory(t.Context(), f.dir, f.c, inventoryLimits()); err != ErrBusy {
			t.Fatal("second owner admitted", err)
		}
		must(t, s.run(true, func(tx transaction) error {
			foreign := digest("damaged anchor")
			return tx.set(s.config.index("anchor", foreign[:]), []byte("damaged anchor"))
		}))
		got, err := s.Inventory(t.Context(), inventoryLimits())
		if err == nil || !reflect.DeepEqual(got, PublicInventory{}) {
			t.Fatal("corrupt inventory was partial success")
		}
	})
}

func TestPublicInventoryRevocationCoverage(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		e := primary(t, s, f)
		ref := crlRegister(t, s, e, crlFirstURL)
		r, _ := crlIssue(t, s, e, ref, 85)
		must(t, s.RecordRevocation(r))
		for _, covered := range []bool{false, true} {
			if covered {
				crlPublish(t, s, e, ref)
			}
			got, err := s.Inventory(t.Context(), inventoryLimits())
			must(t, err)
			item := inventoryItem(t, got, r.Issuance)
			if item.Revocation == nil || item.Revocation.Covered != covered || item.Revocation.Scope != ref ||
				len(got.CRLs) != 1 || got.CRLs[0].Scope != ref || (got.CRLs[0].Number != "") != covered {
				t.Fatal("confused durable revocation and published CRL", item, got.CRLs)
			}
		}
	})
}

func TestInventoryCertificateComponentsAndSLH(t *testing.T) {
	parent := ca(t, "Parent", newKey(t), nil, 1)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "public test subject"},
		KeyUsage: x509.KeyUsageDigitalSignature, NotBefore: clock().Add(-time.Minute), NotAfter: clock().Add(time.Minute),
	}
	pair, err := composite.Generate(composite.MLDSA44Ed25519)
	must(t, err)
	defer pair.Destroy()
	pub, err := pair.PublicKey()
	must(t, err)
	der, err := composite.CreateCompositeSubjectCertificate(template, parent.cert.Raw, pub, parent.key, derLimits())
	must(t, err)
	got, err := inventoryCertificate(der)
	must(t, err)
	cert, err := x509.ParseCertificate(der)
	must(t, err)
	material, err := identity.ParseSPKI(cert.RawSubjectPublicKeyInfo)
	must(t, err)
	if len(got.Components) != 2 || got.Key != material.Digest() || got.SignatureOID != "1.2.840.10045.4.3.2" {
		t.Fatal("composite subject and issuer signature conflated")
	}
	for n, part := range material.Components() {
		if got.Components[n] != part.Digest() {
			t.Fatal("lost composite component identity")
		}
	}
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128f, slhdsa.Pure)
	must(t, err)
	key, err := slhdsa.GenerateKey(rand.Reader, profile)
	must(t, err)
	der, err = composite.CreateSLHSubjectCertificateFromIssuer(template, parent.cert.Raw, key.Public().(*slhdsa.PublicKey), parent.key, derLimits())
	must(t, err)
	got, err = inventoryCertificate(der)
	must(t, err)
	if got.KeyOID != "2.16.840.1.101.3.4.3.21" || len(got.Components) != 0 || got.SignatureOID != "1.2.840.10045.4.3.2" {
		t.Fatal("SLH subject and traditional signature conflated", got.KeyOID)
	}
}

func TestPublicInventoryExistingReceiptBeforeGuard(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		e := primary(t, s, f)
		r, tbs := plan(t, e, 98, "receipt before guard")
		id, err := s.Reserve(r)
		must(t, err)
		must(t, s.Complete(id, sign(t, e, tbs), clock()))
		guardOpen(t, s)
		got, err := s.Inventory(t.Context(), inventoryLimits())
		must(t, err)
		item := inventoryItem(t, got, id)
		if item.State != EffectIssued || item.Leaf == nil || item.Delivery != nil {
			t.Fatal("invented a delivery observation for existing receipt")
		}
		must(t, s.run(true, func(tx transaction) error {
			return write(tx, s.config.index("effect-step", id[:], number(1)), digest("lost effect record"))
		}))
		if _, err := s.Inventory(t.Context(), inventoryLimits()); err == nil {
			t.Fatal("missing effect record was hidden by the receipt")
		}
	})
}
