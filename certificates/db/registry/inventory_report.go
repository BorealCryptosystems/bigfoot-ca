// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"context"
	"encoding/hex"
	"slices"
	"time"

	"github.com/google/uuid"
)

// InventoryReport is an explanatory local report, never a retirement grant.
// Observations are operator-supplied historical claims cross-referenced to
// the snapshot. Missing clients, directions and uses remain unknown. Neither
// an installed anchor nor a recorded certificate proves client acceptance.
type InventoryReport struct {
	Schema                      int
	AsOf                        time.Time
	Inventory                   PublicInventory
	RetirementKeys              []Digest
	Clients                     []ClientDependencies
	Unobserved                  []uuid.UUID
	CurrentCRLs                 []InventoryCRLStatus
	DependentIssuances          []uuid.UUID
	PotentialDependentIssuances []uuid.UUID
}

type ClientDependencies struct {
	ID           string
	Observations []ObservedDependencies
	Alternatives []UseAlternatives
}

// UseAlternatives lists observed paths without the selected retirement keys
// once per use and verification direction, avoiding a quadratic report.
type UseAlternatives struct {
	Use      string
	Purpose  string
	Evidence []AlternativeEvidence
}

// AlternativeEvidence retains the date and availability of a historical
// observation. Availability in this registry does not prove current client trust.
type AlternativeEvidence struct {
	EvidenceSHA256  string
	ObservedAt      string
	AnchorAvailable bool
}

// ObservedDependencies keeps the actual selected path separate from all
// other archived paths. Alternatives are evidence references for the same
// declared client, use and purpose, not a claim of current interchangeability.
type ObservedDependencies struct {
	Observation                      PathObservation
	SelectedPath                     Path
	Chain                            []InventoryCertificate
	CRL                              *InventoryCRL
	Affected                         []Digest
	AnchorAvailable                  bool
	ChainWithinValidityAtObservation bool
	CRLStatus                        *ObservedCRLStatus
}

// InventoryReport joins an authorized live snapshot and bounded observations.
// It performs no signing, trust mutation, delivery or network verification.
func (s *Store) InventoryReport(ctx context.Context, observations InventoryObservations, retiring []Digest, at time.Time, limits InventoryLimits) (InventoryReport, error) {
	if err := inventoryReportInput(observations, retiring, at); err != nil {
		return InventoryReport{}, err
	}
	inv, err := s.Inventory(ctx, limits)
	if err != nil {
		return InventoryReport{}, err
	}
	return assessInventory(ctx, inv, observations, retiring, at)
}

// InspectInventoryReport is the offline counterpart under the existing site
// owner lock. The source must be stopped; all supplied files remain local.
func InspectInventoryReport(ctx context.Context, dir string, config Config, observations InventoryObservations, retiring []Digest, at time.Time, limits InventoryLimits) (InventoryReport, error) {
	if err := inventoryReportInput(observations, retiring, at); err != nil {
		return InventoryReport{}, err
	}
	inv, err := InspectInventory(ctx, dir, config, limits)
	if err != nil {
		return InventoryReport{}, err
	}
	return assessInventory(ctx, inv, observations, retiring, at)
}

func inventoryReportInput(f InventoryObservations, retiring []Digest, at time.Time) error {
	if at.IsZero() || at.Year() < 1 || at.Year() > 9999 {
		return inventoryObservationError("report-time", 0, 0, ErrInvalid)
	}
	if len(retiring) > 256 {
		return inventoryObservationError("retirement-key-limit", 0, 0, ErrInvalid)
	}
	if err := f.validate(); err != nil {
		return err
	}
	seen := make(map[Digest]bool, len(retiring))
	for _, key := range retiring {
		if !present(key) || seen[key] {
			return inventoryObservationError("retirement-key-invalid", 0, 0, ErrInvalid)
		}
		seen[key] = true
	}
	return nil
}

func assessInventory(ctx context.Context, inv PublicInventory, f InventoryObservations, retiring []Digest, at time.Time) (InventoryReport, error) {
	if err := ctx.Err(); err != nil {
		return InventoryReport{}, err
	}
	if f.Authority != inv.Authority.String() {
		return InventoryReport{}, inventoryObservationError("authority-mismatch", 0, 0, ErrMissing)
	}
	out := InventoryReport{Schema: 1, AsOf: at.UTC(), Inventory: inv, RetirementKeys: slices.Clone(retiring)}
	pathsByHash := make(map[Digest]InventoryPath, len(inv.Paths))
	for _, p := range inv.Paths {
		pathsByHash[p.Path.Chain] = p
	}
	items := make(map[uuid.UUID]InventoryIssuance, len(inv.Issuances))
	for _, item := range inv.Issuances {
		items[item.ID] = item
	}
	lists := make(map[Digest]InventoryCRL, len(inv.CRLs))
	for _, list := range inv.CRLs {
		lists[list.Scope] = list
		out.CurrentCRLs = append(out.CurrentCRLs, InventoryCRLStatus{
			Scope: list.Scope, Fingerprint: list.Fingerprint,
			AtReport: inventoryTime(at, list.ThisUpdate, list.NextUpdate),
		})
	}
	anchors := make(map[Digest]bool, len(inv.Anchors))
	knownKeys := make(map[Digest]bool)
	remember := func(c InventoryCertificate) {
		knownKeys[c.Key] = true
		for _, key := range c.Components {
			knownKeys[key] = true
		}
	}
	for _, anchor := range inv.Anchors {
		anchors[anchor.Fingerprint] = true
		remember(anchor)
	}
	for _, path := range inv.Paths {
		for _, cert := range path.Certificates {
			remember(cert)
		}
	}
	for _, item := range inv.Issuances {
		if item.Leaf != nil {
			remember(*item.Leaf)
		}
	}
	for _, key := range retiring {
		if !knownKeys[key] {
			return InventoryReport{}, inventoryObservationError("retirement-key-unknown", 0, 0, ErrMissing)
		}
	}
	observed := make(map[uuid.UUID]bool)
	for ci, client := range f.Clients {
		result := ClientDependencies{ID: client.ID}
		for oi, o := range client.Observations {
			if err := ctx.Err(); err != nil {
				return InventoryReport{}, err
			}
			when, err := time.Parse(time.RFC3339Nano, o.ObservedAt)
			if err != nil || when.After(at) {
				return InventoryReport{}, inventoryObservationError("time-after-report", ci+1, oi+1, ErrInvalid)
			}
			d := ObservedDependencies{Observation: clonePathObservation(o)}
			if o.Certificate != nil {
				id, err := uuid.Parse(o.Certificate.Issuance)
				item, ok := items[id]
				if err != nil || !ok || item.Leaf == nil {
					return InventoryReport{}, inventoryObservationError("issuance-not-issued", ci+1, oi+1, ErrMissing)
				}
				chosen, err := observedInventoryPath(pathsByHash, item.Path.Generation, o.Certificate.ChainSHA256[1:])
				if err != nil {
					return InventoryReport{}, inventoryObservationError("path-not-recorded", ci+1, oi+1, err)
				}
				d.SelectedPath = chosen.Path
				d.Chain = append(slices.Clone(chosen.Certificates), *item.Leaf)
				if !observedChainMatches(d.Chain, o.Certificate.ChainSHA256, o.Certificate.AnchorKeySHA256) {
					return InventoryReport{}, inventoryObservationError("certificate-chain-mismatch", ci+1, oi+1, ErrInvalid)
				}
				observed[id] = true
			} else {
				scope, err := inventoryDigest(o.CRL.ScopeSHA256)
				if err != nil {
					return InventoryReport{}, err
				}
				list, ok := lists[scope]
				if !ok {
					return InventoryReport{}, inventoryObservationError("crl-scope-unknown", ci+1, oi+1, ErrMissing)
				}
				d.CRL = &list
				d.CRLStatus = &ObservedCRLStatus{
					DERCurrent:    present(list.Fingerprint) && hex.EncodeToString(list.Fingerprint[:]) == o.CRL.DERSHA256,
					AtObservation: InventoryTimeUnknown, AtReport: InventoryTimeUnknown,
				}
				if d.CRLStatus.DERCurrent {
					d.CRLStatus.AtObservation = inventoryTime(when, list.ThisUpdate, list.NextUpdate)
					d.CRLStatus.AtReport = inventoryTime(at, list.ThisUpdate, list.NextUpdate)
				}
				chosen, err := observedInventoryPath(pathsByHash, list.Owner.Generation, o.CRL.ChainSHA256)
				if err != nil {
					return InventoryReport{}, inventoryObservationError("path-not-recorded", ci+1, oi+1, err)
				}
				d.SelectedPath = chosen.Path
				d.Chain = slices.Clone(chosen.Certificates)
				if !observedChainMatches(d.Chain, o.CRL.ChainSHA256, o.CRL.AnchorKeySHA256) {
					return InventoryReport{}, inventoryObservationError("crl-chain-mismatch", ci+1, oi+1, ErrInvalid)
				}
			}
			d.AnchorAvailable = anchors[d.Chain[0].Fingerprint]
			d.ChainWithinValidityAtObservation = inventoryChainWithin(d.Chain, when)
			d.Affected = inventoryAffectedKeys(d.Chain, retiring)
			result.Observations = append(result.Observations, d)
		}
		result.Alternatives = observedAlternatives(result.Observations)
		out.Clients = append(out.Clients, result)
	}
	for _, item := range inv.Issuances {
		if item.Leaf == nil {
			if item.State == EffectUncertain || item.State == EffectIsolated {
				path, ok := pathsByHash[item.Path.Chain]
				if !ok || path.Path != item.Path {
					return InventoryReport{}, ErrStore
				}
				if len(inventoryAffectedKeys(path.Certificates, retiring)) > 0 {
					out.PotentialDependentIssuances = append(out.PotentialDependentIssuances, item.ID)
				}
			}
			continue
		}
		if !observed[item.ID] {
			out.Unobserved = append(out.Unobserved, item.ID)
		}
		path, ok := pathsByHash[item.Path.Chain]
		if !ok || path.Path != item.Path {
			return InventoryReport{}, ErrStore
		}
		if len(inventoryAffectedKeys(path.Certificates, retiring)) > 0 ||
			len(inventoryAffectedKeys([]InventoryCertificate{*item.Leaf}, retiring)) > 0 {
			out.DependentIssuances = append(out.DependentIssuances, item.ID)
		}
	}
	if err := ctx.Err(); err != nil {
		return InventoryReport{}, err
	}
	return out, nil
}

// A recertified issuer keeps its generation, material and name. Select the
// observed archived path by every DER reference, rather than assuming that
// the issuance-time path was the one the client selected. This is a metadata
// correlation, not independent authentication of the supplied client trace.
func observedInventoryPath(paths map[Digest]InventoryPath, generation uuid.UUID, hashes []string) (InventoryPath, error) {
	refs := make([]Digest, 0, len(hashes))
	for i := len(hashes) - 1; i >= 0; i-- {
		ref, err := inventoryDigest(hashes[i])
		if err != nil {
			return InventoryPath{}, err
		}
		refs = append(refs, ref)
	}
	path, ok := paths[chainDigest(refs)]
	if !ok || path.Path.Generation != generation || len(path.Certificates) == 0 {
		return InventoryPath{}, ErrMissing
	}
	return path, nil
}

func observedChainMatches(chain []InventoryCertificate, hashes []string, anchor string) bool {
	if len(chain) == 0 || len(chain) != len(hashes) || hex.EncodeToString(chain[0].Key[:]) != anchor {
		return false
	}
	for n, cert := range chain {
		if hex.EncodeToString(cert.Fingerprint[:]) != hashes[len(chain)-1-n] {
			return false
		}
	}
	return true
}

func observedAlternatives(observations []ObservedDependencies) []UseAlternatives {
	type use struct{ name, purpose string }
	affected := make(map[use]bool)
	for _, d := range observations {
		if len(d.Affected) > 0 {
			affected[use{d.Observation.Use, d.Observation.Purpose}] = true
		}
	}
	positions := make(map[use]int)
	var out []UseAlternatives
	for _, d := range observations {
		key := use{d.Observation.Use, d.Observation.Purpose}
		if !affected[key] || len(d.Affected) != 0 || !d.ChainWithinValidityAtObservation {
			continue
		}
		n, found := positions[key]
		if !found {
			n = len(out)
			positions[key] = n
			out = append(out, UseAlternatives{Use: key.name, Purpose: key.purpose})
		}
		out[n].Evidence = append(out[n].Evidence, AlternativeEvidence{
			EvidenceSHA256:  d.Observation.EvidenceSHA256,
			ObservedAt:      d.Observation.ObservedAt,
			AnchorAvailable: d.AnchorAvailable,
		})
	}
	return out
}

func clonePathObservation(o PathObservation) PathObservation {
	if o.Certificate != nil {
		c := *o.Certificate
		c.ChainSHA256 = slices.Clone(c.ChainSHA256)
		o.Certificate = &c
	}
	if o.CRL != nil {
		c := *o.CRL
		c.ChainSHA256 = slices.Clone(c.ChainSHA256)
		o.CRL = &c
	}
	if o.TLS != nil {
		tls := *o.TLS
		o.TLS = &tls
	}
	return o
}

// inventoryAffectedKeys follows both standalone material and composite
// components; the same key is returned once in the operator's selection order.
func inventoryAffectedKeys(chain []InventoryCertificate, retiring []Digest) []Digest {
	var affected []Digest
	for _, key := range retiring {
		if slices.ContainsFunc(chain, func(c InventoryCertificate) bool {
			return c.Key == key || slices.Contains(c.Components, key)
		}) {
			affected = append(affected, key)
		}
	}
	return affected
}
