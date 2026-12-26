// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"slices"
	"testing"
	"time"
)

func TestInventoryAlternativeRejectsInvalidObservationTime(t *testing.T) {
	_, s, obs, retiring, _ := inventoryReportFixture(t, Bolt)
	alternative := clonePathObservation(obs.Clients[1].Observations[1])
	alternative.Purpose = "tls-server"
	for _, when := range []time.Time{clock().Add(-2 * time.Hour), clock().Add(2 * time.Hour)} {
		t.Run(when.Format(time.RFC3339), func(t *testing.T) {
			alternative.ObservedAt = when.Format(time.RFC3339)
			obs.Clients[1].Observations = append(obs.Clients[1].Observations[:2:2], alternative)
			report, err := s.InventoryReport(t.Context(), obs, []Digest{retiring}, clock().Add(3*time.Hour), inventoryLimits())
			must(t, err)
			if len(report.Clients[1].Alternatives) != 0 {
				t.Fatal("invalid-at-observation chain admitted as alternative")
			}
		})
	}
}

func TestInventoryAlternativeAnchorAvailability(t *testing.T) {
	_, s, obs, retiring, _ := inventoryReportFixture(t, Bolt)
	alternative := clonePathObservation(obs.Clients[1].Observations[1])
	alternative.Purpose = "tls-server"
	obs.Clients[1].Observations = append(obs.Clients[1].Observations, alternative)
	inv, err := s.Inventory(t.Context(), inventoryLimits())
	must(t, err)
	for _, available := range []bool{true, false} {
		if !available {
			// Public projection only: keep the observed archived path, but remove
			// approved anchors. This does not simulate an issuing component.
			inv.Anchors = nil
		}
		report, err := assessInventory(t.Context(), inv, obs, []Digest{retiring}, clock())
		must(t, err)
		alts := report.Clients[1].Alternatives
		if len(alts) != 1 || len(alts[0].Evidence) != 1 {
			t.Fatal("historical alternative disappeared")
		}
		evidence := alts[0].Evidence[0]
		if evidence.ObservedAt != alternative.ObservedAt ||
			evidence.EvidenceSHA256 != alternative.EvidenceSHA256 || evidence.AnchorAvailable != available {
			t.Fatal("alternative lost its date, reference or actual anchor availability")
		}
	}
}

func TestInventoryRetirementWithoutObservations(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		_, s, obs, retiring, unknown := inventoryReportFixture(t, engine)
		report, err := s.InventoryReport(t.Context(), obs, []Digest{retiring}, clock(), inventoryLimits())
		must(t, err)
		original := report.Clients[1].Observations[0].Observation.Certificate.Issuance
		if len(report.DependentIssuances) != 2 || !slices.Contains(report.DependentIssuances, unknown) {
			t.Fatal("non-observed dependent leaf was omitted")
		}
		obs.Clients = nil
		noClients, err := s.InventoryReport(t.Context(), obs, []Digest{retiring}, clock(), inventoryLimits())
		must(t, err)
		if !slices.Equal(report.DependentIssuances, noClients.DependentIssuances) ||
			len(noClients.Unobserved) != 3 {
			t.Fatal("retirement depended on the presence of client observations", original)
		}
		for _, item := range report.Inventory.Issuances {
			leafReport, err := s.InventoryReport(t.Context(), obs, []Digest{item.Leaf.Key}, clock(), inventoryLimits())
			must(t, err)
			if !slices.Contains(leafReport.DependentIssuances, item.ID) {
				t.Fatal("retiring leaf material omitted its own certificate")
			}
		}
	})
}
