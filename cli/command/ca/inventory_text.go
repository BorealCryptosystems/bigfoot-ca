// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"fmt"
	"io"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/google/uuid"
)

// Only declared uses are enumerated; no absent use is inferred from another
// observation. Each use retains independent verification directions.
func writeInventoryDirections(w io.Writer, client registry.ClientDependencies) error {
	directions := make(map[string]map[string]bool)
	var uses []string
	for _, d := range client.Observations {
		use := d.Observation.Use
		if directions[use] == nil {
			directions[use] = make(map[string]bool)
			uses = append(uses, use)
		}
		directions[use][d.Observation.Purpose] = true
	}
	for _, use := range uses {
		for _, direction := range []string{"enrollment", "tls-server", "tls-client", "crl"} {
			status := "UNKNOWN"
			if directions[use][direction] {
				status = "OBSERVED (historical)"
			}
			if _, err := fmt.Fprintf(w, "  Client %s, use %s, %s: %s\n", client.ID, use, direction, status); err != nil {
				return err
			}
		}
	}
	return nil
}

func writeInventoryRetirement(w io.Writer, report registry.InventoryReport) error {
	for _, key := range report.RetirementKeys {
		if _, err := fmt.Fprintf(w, "Retirement key %x\n", key); err != nil {
			return err
		}
	}
	if len(report.RetirementKeys) == 0 {
		if _, err := fmt.Fprintln(w, "No retirement key selected; dependencies not evaluated."); err != nil {
			return err
		}
	} else {
		if _, err := fmt.Fprintf(w, "%d issued certificates depend on retirement keys in their recorded issuance path or leaf.\n", len(report.DependentIssuances)); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(w, "%d uncertain or isolated effects potentially depend on retirement keys in their recorded path.\n", len(report.PotentialDependentIssuances)); err != nil {
			return err
		}
	}
	states := make(map[uuid.UUID]registry.EffectState, len(report.Inventory.Issuances))
	for _, item := range report.Inventory.Issuances {
		states[item.ID] = item.State
	}
	for _, id := range report.PotentialDependentIssuances {
		state := states[id]
		if state == "" {
			state = "unknown"
		}
		if _, err := fmt.Fprintf(w, "  Potentially dependent effect %s: state=%s; recorded issuer path uses selected key; leaf not known. See issuance and revocation details.\n", id, state); err != nil {
			return err
		}
	}
	for _, id := range report.DependentIssuances {
		if _, err := fmt.Fprintf(w, "  Dependent issuance %s\n", id); err != nil {
			return err
		}
	}
	for _, item := range report.Inventory.Issuances {
		delivery := "not recorded"
		if item.Delivery != nil {
			delivery = string(*item.Delivery)
		}
		if _, err := fmt.Fprintf(w, "  Issuance %s adapter delivery: %s (not peer acknowledgement)\n", item.ID, delivery); err != nil {
			return err
		}
		if item.Revocation == nil {
			if _, err := fmt.Fprintf(w, "  Issuance %s: no durable revocation in this snapshot\n", item.ID); err != nil {
				return err
			}
		} else {
			v := item.Revocation
			if _, err := fmt.Fprintf(w, "  Issuance %s revoked: scope %x, sequence %d, historical CRL coverage=%t, conservatory=%t\n",
				item.ID, v.Scope, v.Sequence, v.Covered, v.Conservatory); err != nil {
				return err
			}
		}
	}
	return nil
}
