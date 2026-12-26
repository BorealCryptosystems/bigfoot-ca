// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package issuers

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
)

func acmeCatalogFixture(t *testing.T) (*nativeSite, registry.Authorization, []byte, *x509.Certificate) {
	t.Helper()
	f := openNativeSite(t, ec(t), []identity.PublicKey{}, false)
	p, err := f.store.LoadProposal(f.head.Candidate)
	must(t, err)
	p.Expected, p.Previous = f.head.Number, f.head.Candidate
	p.Spec.Bindings = append(p.Spec.Bindings, registry.IssuerBinding{Protocol: registry.ACME, Provisioner: "test", Fixed: f.spec.Path.Generation})
	ref, err := f.store.PrepareRevision(p, time.Now())
	must(t, err)
	f.head, err = f.catalog.Activate(t.Context(), f.g, f.store, registry.Activation{
		OtherRoles: []identity.PublicKey{}, Candidate: ref, Expected: f.head, Authority: p.Authority, Epoch: p.Epoch, Policy: p.Policy, Approval: p.Approval,
	})
	must(t, err)
	auth, csr, leaf := f.request(t, ec(t))
	var assigned registry.Assignment
	must(t, f.g.AssignOrder(t.Context(), f.store, f.head, "test", func(a registry.Assignment) error { assigned = a; return nil }))
	auth.Original.Protocol = registry.ACME
	auth.Original.Assignment = assigned
	auth.Original.Operation = ""
	auth.Original.Account = sha256.Sum256([]byte("account"))
	auth.Original.Order = sha256.Sum256([]byte("order"))
	auth.Facts.Account = "account"
	auth.Facts.Scope.Protocol = decision.ACME
	auth.Facts.Intent = ""
	auth.Facts.Proof = decision.OrderAndCSR
	auth.Initial.Scope = auth.Facts.Scope
	auth.Current = auth.Initial
	return f, auth, csr, leaf
}

func TestCatalogACMEIssuance(t *testing.T) {
	f, auth, csr, leaf := acmeCatalogFixture(t)
	classify := func(a registry.Authorization) (registry.Authorization, error) {
		return f.store.ClassifyACME(a, nil, 0, time.Now())
	}
	claimed := false
	dispatch := func(context.Context, int, int) error {
		if claimed {
			return errors.New("order already engaged")
		}
		claimed = true
		return nil
	}
	result, err := f.catalog.IssueACME(t.Context(), f.g, f.store, f.head, auth, csr, leaf, classify, dispatch)
	must(t, err)
	if !claimed || len(result.Leaf) == 0 {
		t.Fatal("missing effect or dispatch")
	}
	cert, err := x509.ParseCertificate(result.Leaf)
	must(t, err)
	path, err := f.store.LoadPath(auth.Original.Path)
	must(t, err)
	parent, err := x509.ParseCertificate(path.DER[len(path.DER)-1])
	must(t, err)
	must(t, cert.CheckSignatureFrom(parent))
	must(t, cert.VerifyHostname(leaf.DNSNames[0]))
	if _, err = f.catalog.IssueACME(t.Context(), f.g, f.store, f.head, auth, csr, leaf, classify, dispatch); err == nil {
		t.Fatal("repeated signing accepted")
	}
	stored, err := f.store.ByIntent(registry.ACME, auth.Original.Intent, auth.Original.Principal)
	must(t, err)
	if stored.Request.Account != auth.Original.Account || stored.Request.Order != auth.Original.Order ||
		stored.Request.Assignment != auth.Original.Assignment {
		t.Fatal("lost order binding")
	}
	recovered, err := f.g.Deliver(t.Context(), f.store, stored.ID, auth.Original.Principal)
	must(t, err)
	if !bytes.Equal(recovered.Leaf, result.Leaf) {
		t.Fatal("recovery changed certificate")
	}
}

func TestCatalogACMERejectsRebinding(t *testing.T) {
	for _, field := range []string{"account", "order", "assignment", "policy", "csr", "dispatch"} {
		t.Run(field, func(t *testing.T) {
			f, auth, csr, leaf := acmeCatalogFixture(t)
			dispatched := false
			dispatch := func(context.Context, int, int) error { dispatched = true; return nil }
			classify := func(a registry.Authorization) (registry.Authorization, error) {
				switch field {
				case "account":
					a.Original.Account = sha256.Sum256([]byte("another account"))
				case "order":
					a.Original.Order = sha256.Sum256([]byte("another order"))
				case "assignment":
					a.Original.Assignment.Epoch++
				case "policy":
					a.Current.Global.Issue = decision.Deny
				}
				return f.store.ClassifyACME(a, nil, 0, time.Now())
			}
			if field == "csr" {
				csr = append(bytes.Clone(csr), 0)
			}
			if field == "dispatch" {
				dispatch = nil
			}
			_, err := f.catalog.IssueACME(t.Context(), f.g, f.store, f.head, auth, csr, leaf, classify, dispatch)
			if err == nil || dispatched {
				t.Fatal("invalid operation reached dispatch", err)
			}
			_, err = f.store.ByIntent(registry.ACME, auth.Original.Intent, auth.Original.Principal)
			if !errors.Is(err, registry.ErrMissing) {
				t.Fatal("invalid operation reserved an effect", err)
			}
		})
	}
}
