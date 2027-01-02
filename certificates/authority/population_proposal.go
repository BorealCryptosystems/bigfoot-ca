// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"slices"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/google/uuid"
)

func populationProposal(ctx context.Context, s *registry.Store, c registry.PopulationCatalog, in PopulationRequest, v *PopulationView, actor string) (registry.PopulationPlan, error) {
	var empty registry.PopulationPlan
	d := registry.PopulationDraft{Base: v.Revision, Action: "configure", Reason: in.Reason, Author: actor, Emergency: in.Emergency}
	// Bind the exact selection and administrative intent without persisting
	// potentially identifying search expressions or CSV input.
	hash := sha256.New()
	if err := jsonv2.MarshalWrite(hash, in, json.DefaultOptionsV1()); err != nil {
		return empty, registry.ErrInvalid
	}
	d.Command = in.Action
	d.Parameters = registry.Digest(hash.Sum(nil))
	d.ReferenceTime = v.At
	var err error
	switch in.Action {
	case "group.move", "group.split", "group.merge":
		err = selectPopulationMoves(ctx, s, c, in, v, &d)
	case "restriction.set", "restriction.remove", "exception.set", "exception.revoke":
		err = changePopulationRules(&c, in, &d)
	case "policy.remove-profile":
		err = removePopulationProfile(&c, in, v)
	case "group.create", "group.clone", "group.update", "group.rename", "group.archive", "group.disable", "group.enable", "group.delete", "policy.set", "policy.clear":
		err = editPopulationGroup(&c, in, &d)
	default:
		return empty, registry.ErrInvalid
	}
	if err != nil {
		return empty, err
	}
	d.Catalog = c
	plan, err := s.PreparePopulation(ctx, d)
	if err == nil && d.Action == "merge" {
		// Count is bounded by the draft fingerprint slice.
		v.Selection = &decision.SelectionReport{Matched: int(plan.Count)}
	}
	return plan, err
}

func editPopulationGroup(c *registry.PopulationCatalog, in PopulationRequest, d *registry.PopulationDraft) error {
	if in.Action == "group.create" {
		if d.Reason == "" {
			d.Reason = "Create certificate group"
		}
		id, err := uuid.NewRandom()
		if err != nil {
			return err
		}
		c.Groups = append(c.Groups, registry.CertificateGroup{ID: id, Name: in.Name, Description: in.Description, Access: in.Access, State: registry.GroupActive})
		return nil
	}
	if in.Group == "" {
		return registry.ErrInvalid
	}
	group, err := c.Resolve(in.Group)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(c.Groups, func(g registry.CertificateGroup) bool { return g.ID == group.ID })
	if group.State == registry.GroupArchived && in.Action != "group.delete" && in.Action != "group.clone" {
		return registry.ErrConflict
	}
	switch in.Action {
	case "group.rename":
		group.Name = in.Name
	case "group.update":
		if in.Description != "" {
			group.Description = in.Description
		}
		if in.Access != nil {
			group.Access = in.Access
		}
	case "group.clone":
		id, err := uuid.NewRandom()
		if err != nil {
			return err
		}
		group.ID = id
		group.State = registry.GroupDisabled
		group.Name = in.Name
		group.Access = nil
		if group.Policy != nil {
			policy := *group.Policy
			policy.Group = id.String()
			policy.Version = 1
			group.Policy = &policy
		}
		c.Groups = append(c.Groups, group)
		return nil
	case "group.disable":
		group.State = registry.GroupDisabled
	case "group.enable":
		group.State = registry.GroupActive
	case "group.archive":
		group.State = registry.GroupArchived
	case "group.delete":
		if group.Policy != nil || len(group.Access) > 0 {
			return registry.ErrConflict
		}
		c.Groups = slices.Delete(c.Groups, i, i+1)
		return nil
	case "policy.set":
		if in.Policy == nil || in.Policy.Group != "" && in.Policy.Group != group.ID.String() && in.Policy.Group != group.Name {
			return registry.ErrInvalid
		}
		p := *in.Policy
		p.Group = group.ID.String()
		group.Policy = &p
	case "policy.clear":
		group.Policy = nil
	}
	c.Groups[i] = group
	return nil
}

func changePopulationRules(c *registry.PopulationCatalog, in PopulationRequest, d *registry.PopulationDraft) error {
	switch in.Action {
	case "restriction.set":
		if in.Restriction == nil {
			return registry.ErrInvalid
		}
		r := *in.Restriction
		if d.Emergency && r.State != decision.Prohibit && r.State != decision.Restrict {
			return registry.ErrInvalid
		}
		r.Author = d.Author
		if d.Reason == "" {
			d.Reason = r.Reason
		}
		if r.Group != "" {
			group, err := c.Resolve(r.Group)
			if err != nil {
				return err
			}
			r.Group = group.ID.String()
		}
		c.Restrictions = slices.DeleteFunc(c.Restrictions, func(old decision.Restriction) bool { return old.ID == r.ID })
		c.Restrictions = append(c.Restrictions, r)
	case "restriction.remove":
		n := len(c.Restrictions)
		c.Restrictions = slices.DeleteFunc(c.Restrictions, func(old decision.Restriction) bool { return old.ID == in.Name })
		if len(c.Restrictions) == n {
			return registry.ErrMissing
		}
	case "exception.set":
		if in.Exception == nil {
			return registry.ErrInvalid
		}
		e := *in.Exception
		e.Author = d.Author
		if e.Approver == "" {
			e.Approver = d.Author
		}
		if e.Group != "" {
			group, err := c.Resolve(e.Group)
			if err != nil {
				return err
			}
			e.Group = group.ID.String()
		}
		if d.Reason == "" {
			d.Reason = e.Reason
		}
		c.Exceptions = slices.DeleteFunc(c.Exceptions, func(old decision.Exemption) bool { return old.ID == e.ID })
		c.Exceptions = append(c.Exceptions, e)
	case "exception.revoke":
		n := len(c.Exceptions)
		c.Exceptions = slices.DeleteFunc(c.Exceptions, func(old decision.Exemption) bool { return old.ID == in.Name })
		if len(c.Exceptions) == n {
			return registry.ErrMissing
		}
	}
	return nil
}

func removePopulationProfile(c *registry.PopulationCatalog, in PopulationRequest, v *PopulationView) error {
	a := in.Subject
	if in.Algorithm != "" {
		parsed, err := decision.ParsePopulationAlgorithm(in.Algorithm)
		if err != nil || a != (decision.Algorithm{}) && a != parsed {
			return registry.ErrInvalid
		}
		a = parsed
	}
	if a == (decision.Algorithm{}) || len(in.Groups) == 0 {
		return registry.ErrInvalid
	}
	seen := map[uuid.UUID]bool{}
	for _, name := range in.Groups {
		if name == "" {
			return registry.ErrInvalid
		}
		group, err := c.Resolve(name)
		if err != nil || seen[group.ID] || group.Policy == nil || group.State == registry.GroupArchived {
			return registry.ErrConflict
		}
		seen[group.ID] = true
		changed := false
		for i := range group.Policy.Windows {
			w := &group.Policy.Windows[i]
			if !w.End.IsZero() && !v.At.Before(w.End) || !slices.Contains(w.Profiles, a) {
				continue
			}
			changed = true
			w.Profiles = slices.DeleteFunc(w.Profiles, func(item decision.Algorithm) bool { return item == a })
			if len(w.Profiles) == 0 {
				*w = decision.Window{ID: w.ID, Operation: w.Operation, Start: w.Start, End: w.End}
				v.Assumptions = append(v.Assumptions, "No remaining profile, explicit denial for "+group.ID.String()+"/"+w.ID)
			}
		}
		if changed {
			group.Policy.Version++
		}
	}
	return nil
}

func selectPopulationMoves(ctx context.Context, s *registry.Store, c registry.PopulationCatalog, in PopulationRequest, v *PopulationView, d *registry.PopulationDraft) error {
	if in.To == "" || in.Action == "group.split" && in.From == "" {
		return registry.ErrInvalid
	}
	target, err := c.Resolve(in.To)
	if err != nil || target.State != registry.GroupActive {
		return registry.ErrConflict
	}
	d.Action = strings.TrimPrefix(in.Action, "group.")
	d.Target = target.ID
	sources := map[uuid.UUID]bool{}
	var selector *decision.SelectionMatcher
	names := in.Groups
	if d.Action == "merge" {
		if len(names) < 2 || in.From != "" || in.Select != (decision.SelectionFilter{}) {
			return registry.ErrInvalid
		}
		v.Assumptions = append(v.Assumptions, "Existing target policy retained. Source groups, excluded members and return origins remain unchanged. Access grants and exceptions are not copied.")
	} else {
		if len(names) != 0 {
			return registry.ErrInvalid
		}
		if in.From != "" {
			names = []string{in.From}
		}
		selector, err = decision.CompileSelection(in.Select, v.At)
		if err != nil {
			return err
		}
	}
	for _, name := range names {
		g, err := c.Resolve(name)
		if name == "" || err != nil || g.ID == target.ID || sources[g.ID] || d.Action == "merge" && g.ID == registry.DefaultGroupID(c.Authority) {
			return registry.ErrInvalid
		}
		sources[g.ID] = true
	}
	err = s.WalkInventory(ctx, d.Base, func(m registry.CertificateMembership, row decision.InventoryRow) error {
		if len(sources) > 0 && !sources[m.Current] {
			return nil
		}
		if selector != nil {
			ok, err := selector.Match(row)
			if err != nil || !ok {
				return err
			}
		}
		d.Fingerprints = append(d.Fingerprints, m.Fingerprint)
		return nil
	})
	if err != nil {
		return err
	}
	if selector != nil {
		report, err := selector.Finish()
		if err != nil {
			return err
		}
		v.Selection = &report
	}
	if len(d.Fingerprints) == 0 {
		return registry.ErrMissing
	}
	return nil
}
