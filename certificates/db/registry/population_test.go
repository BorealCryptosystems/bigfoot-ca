// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestPopulationSelection(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		d := selectionPair(t, engine)
		member := digest("authenticated A")
		d.q.Spec.Bindings = append(d.q.Spec.Bindings,
			IssuerBinding{Protocol: Native, Provisioner: "provisioner", Fixed: d.e1.path.Generation, Population: "vpn", Principals: []Digest{member}},
			IssuerBinding{Protocol: ACME, Provisioner: "provisioner", Fixed: d.e1.path.Generation, Population: "vpn", Principals: []Digest{member}},
		)
		d.activate(t)
		_, catalog, err := d.s.CertificateGroups()
		must(t, err)
		if len(catalog.Groups) != 3 || catalog.Groups[1].Name == catalog.Groups[2].Name || catalog.Groups[1].ID == catalog.Groups[2].ID {
			t.Fatal("legacy scopes collapsed")
		}
		for _, g := range catalog.Groups[1:] {
			if g.State != GroupDisabled || len(g.Access) != 1 || g.Access[0].Binding != "vpn" {
				t.Fatal("legacy projection changed admission")
			}
		}
		a := choice("A")
		a.Principal = member
		b := choice("B")
		first, err := d.g.AssignIssuer(t.Context(), d.s, d.head, a)
		must(t, err)
		other, err := d.g.AssignIssuer(t.Context(), d.s, d.head, b)
		must(t, err)
		if first.Path != other.Path || first.EffectivePopulation() != "vpn" || other.EffectivePopulation() != "all" {
			t.Fatal("authenticated populations were not independently bound")
		}
		var order Assignment
		must(t, d.g.AssignAuthenticatedOrder(t.Context(), d.s, d.head, "provisioner", member, func(a Assignment) error {
			order = a
			return nil
		}))
		if order.EffectivePopulation() != "vpn" {
			t.Fatal("account population lost")
		}
		for i := range d.q.Spec.Bindings {
			if d.q.Spec.Bindings[i].Population == "vpn" {
				d.q.Spec.Bindings[i].Fixed = d.e3.path.Generation
			}
		}
		d.activate(t)
		observed, err := d.g.AssignIssuer(t.Context(), d.s, d.head, a)
		must(t, err)
		if observed != first {
			t.Fatal("existing intent changed population or issuer")
		}
		a.Intent = digest("new A")
		moved, err := d.g.AssignIssuer(t.Context(), d.s, d.head, a)
		must(t, err)
		b.Intent = digest("new B")
		stayed, err := d.g.AssignIssuer(t.Context(), d.s, d.head, b)
		must(t, err)
		if moved.Path != d.e3.path || stayed.Path != d.e1.path || moved.EffectivePopulation() != "vpn" {
			t.Fatal("migration leaked to another population")
		}
		// A signed selector does not override a fixed population binding.
		a.Intent = digest("unauthorized A selector")
		if _, err := d.g.AssignIssuer(t.Context(), d.s, d.head, choose(a, d.e1.path.Generation)); err == nil {
			t.Fatal("member selected a foreign issuer")
		}
	})
}

func TestPopulationBindingsRefuseAmbiguity(t *testing.T) {
	base := IssuerBinding{Protocol: Native, Provisioner: "p", Population: "vpn", Principals: []Digest{digest("A")}}
	for _, mutate := range []func(*IssuerBinding){
		func(b *IssuerBinding) { b.Population = "other" },
		func(b *IssuerBinding) { b.Principals = []Digest{digest("B")} },
	} {
		other := base
		mutate(&other)
		if validatePopulationBindings([]IssuerBinding{base, other}, DefaultPopulationPrincipals) == nil {
			t.Fatal("ambiguous membership or population accepted")
		}
	}
	if validatePopulationBindings([]IssuerBinding{{Protocol: Native, Provisioner: "p"}, {Protocol: Native, Provisioner: "p", Population: "other"}}, DefaultPopulationPrincipals) == nil {
		t.Fatal("multiple defaults accepted")
	}
	if validatePopulationBindings([]IssuerBinding{{Protocol: Native, Provisioner: "p", Population: "\n"}}, DefaultPopulationPrincipals) == nil {
		t.Fatal("invalid population accepted")
	}
}

func TestPopulationHistoricalEncoding(t *testing.T) {
	for _, value := range []any{Assignment{}, IssuerBinding{}} {
		encoded, err := json.Marshal(value)
		must(t, err)
		if strings.Contains(string(encoded), "Population") || strings.Contains(string(encoded), "Principals") {
			t.Fatal("historical encoding changed")
		}
	}
	if (Assignment{}).EffectivePopulation() != "all" {
		t.Fatal("historical population changed")
	}
}
