// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"encoding/json"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/google/uuid"
)

// Only the public selection and identity limit overlay the CA file.
// In particular, issuer anchors must not become authentication roots.
type issuerSelection struct {
	Issuers                 json.RawMessage
	Bindings                json.RawMessage
	MaxPopulationPrincipals int `json:"maxPopulationPrincipals,omitempty"`
}

func encodeIssuerSelection(spec registry.RevisionSpec) (issuerSelection, error) {
	states := map[decision.IssuerState]string{decision.Active: "active", decision.Prepared: "prepared", decision.Restricted: "restricted", decision.RevocationOnly: "revocation-only", decision.Retired: "retired"}
	entries := make([]map[string]any, 0, len(spec.Issuers))
	for _, v := range spec.Issuers {
		profile := map[string]any{"name": v.Profile.Name}
		if v.Profile.Curve != "" {
			profile["curve"] = v.Profile.Curve
		}
		if v.Profile.Bits != 0 {
			profile["bits"] = v.Profile.Bits
		}
		row := map[string]any{"generation": v.Path.Generation, "version": publicHex(v.Path.Version), "chain": publicHex(v.Path.Chain), "keyRef": publicHex(v.KeyRef), "profile": profile, "state": states[v.State]}
		if v.CRLScope != (registry.Digest{}) {
			row["crlScope"] = publicHex(v.CRLScope)
		}
		if v.MaxAgeSeconds != 0 {
			row["parentStatus"] = map[string]any{"mode": "fresh", "maxAgeSeconds": v.MaxAgeSeconds}
		}
		if v.ContinuityFrom != uuid.Nil {
			row["dnPolicy"] = map[string]any{"mode": "continuity", "from": v.ContinuityFrom}
		}
		entries = append(entries, row)
	}
	bindings := make([]map[string]any, 0, len(spec.Bindings))
	for _, b := range spec.Bindings {
		row := map[string]any{"protocol": b.Protocol, "provisioner": b.Provisioner}
		if b.Fixed != uuid.Nil {
			row["fixed"] = b.Fixed
		} else {
			row["native"] = map[string]any{"allowed": b.Allowed, "default": b.Default}
		}
		if b.Population != "" {
			row["population"] = b.Population
		}
		if len(b.Principals) > 0 {
			ids := make([]string, len(b.Principals))
			for i, v := range b.Principals {
				ids[i] = publicHex(v)
			}
			row["principals"] = ids
		}
		bindings = append(bindings, row)
	}
	a, err := json.Marshal(entries)
	if err != nil {
		return issuerSelection{}, err
	}
	b, err := json.Marshal(bindings)
	return issuerSelection{Issuers: a, Bindings: b, MaxPopulationPrincipals: spec.MaxPopulationPrincipals}, err
}

func (s issuerSelection) checked(cfg *config.Config, spec registry.RevisionSpec) (*config.IssuerPlan, error) {
	copy := *cfg
	copy.MaxPopulationPrincipals = s.MaxPopulationPrincipals
	copy.Issuers, copy.IssuerBindings = s.Issuers, s.Bindings
	plan, err := copy.ConfiguredIssuerPlan()
	if err != nil {
		return nil, err
	}
	if !plan.Spec().Equal(spec) {
		return nil, registry.ErrConflict
	}
	return plan, nil
}
