// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"hash"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
)

// A page cursor carries no authority. The authenticated request must stay
// in scope. Recompute the snapshot fingerprint on every page: membership,
// revocations and publications can change at the same catalog revision.
type populationPage struct {
	offset, limit int
	expected      string
	sum           hash.Hash
}

func newPopulationPage(in PopulationRequest, v *PopulationView) (*populationPage, error) {
	if in.Limit < 1 || in.Limit > 1000 || v.At.IsZero() {
		return nil, registry.ErrInvalid
	}
	page := &populationPage{limit: in.Limit, sum: sha256.New()}
	if in.Cursor != "" {
		if len(in.Cursor) > 256 {
			return nil, registry.ErrInvalid
		}
		raw, err := base64.RawURLEncoding.Strict().DecodeString(in.Cursor)
		parts := strings.Split(string(raw), "|")
		if err != nil || len(parts) != 3 || len(parts[2]) != 64 {
			return nil, registry.ErrInvalid
		}
		offset, err := strconv.ParseUint(parts[0], 10, 31)
		if err != nil || offset == 0 {
			return nil, registry.ErrInvalid
		}
		at, err := time.Parse(time.RFC3339Nano, parts[1])
		if err != nil || at.IsZero() || !in.At.IsZero() && !at.Equal(in.At) {
			return nil, registry.ErrInvalid
		}
		v.At = at.UTC()
		page.offset = int(offset)
		page.expected = parts[2]
	}
	in.Cursor = ""
	in.At = v.At
	if err := page.include([]any{v.Authority, v.Revision, in}); err != nil {
		return nil, err
	}
	return page, nil
}

func (p *populationPage) include(value any) error {
	if err := json.NewEncoder(p.sum).Encode(value); err != nil {
		return registry.ErrInvalid
	}
	return nil
}

func (p *populationPage) bounds(total int) (int, int, error) {
	if p.offset > total || p.offset != 0 && p.offset == total {
		return 0, 0, registry.ErrConflict
	}
	return p.offset, p.offset + min(total-p.offset, p.limit), nil
}

func (p *populationPage) finish(v *PopulationView, total int) error {
	_, end, err := p.bounds(total)
	if err != nil {
		return err
	}
	return p.advance(v, end < total)
}

func (p *populationPage) advance(v *PopulationView, more bool) error {
	sum := hex.EncodeToString(p.sum.Sum(nil))
	if p.expected != "" && p.expected != sum {
		return registry.ErrConflict
	}
	if more {
		end := p.offset + p.limit
		v.Cursor = base64.RawURLEncoding.EncodeToString([]byte(strconv.Itoa(end) + "|" + v.At.Format(time.RFC3339Nano) + "|" + sum))
	}
	return nil
}

func populationSlice[T any](p *populationPage, v *PopulationView, items []T, dst *[]T) error {
	start, end, err := p.bounds(len(items))
	if err != nil {
		return err
	}
	*dst = items[start:end]
	return p.finish(v, len(items))
}

func (p *populationPage) scan(ctx context.Context, s *registry.Store, v *PopulationView, group string,
	visit func(registry.CertificateMembership, decision.InventoryRow) error) error {
	return s.WalkInventory(ctx, v.Revision, func(m registry.CertificateMembership, row decision.InventoryRow) error {
		if group != "" && row.Group != group {
			return nil
		}
		if err := p.include([]any{m, row.Revoked, row.CRLIdentifier, row.Incomplete}); err != nil {
			return err
		}
		return visit(m, row)
	})
}

// populationReport reads one authorized catalog and the corresponding
// verified inventory, without preparing a plan or consuming a token.
func populationReport(ctx context.Context, s *registry.Store, c registry.PopulationCatalog, in PopulationRequest, v *PopulationView) error {
	page, err := newPopulationPage(in, v)
	if err != nil {
		return err
	}
	groups := c.Groups
	groupID := ""
	if in.Group != "" {
		group, err := c.Resolve(in.Group)
		if err != nil {
			return err
		}
		groups = []registry.CertificateGroup{group}
		groupID = group.ID.String()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	switch in.Action {
	case "group.list", "group.show", "policy.show", "policy.timeline":
		if in.Action != "group.list" && groupID == "" {
			return registry.ErrInvalid
		}
		start, end, err := page.bounds(len(groups))
		if err != nil {
			return err
		}
		v.Groups = groups[start:end]
		v.Counts = make(map[string]int, len(v.Groups))
		for _, g := range v.Groups {
			v.Counts[g.ID.String()] = 0
		}
		if err := page.scan(ctx, s, v, groupID, func(_ registry.CertificateMembership, row decision.InventoryRow) error {
			if _, ok := v.Counts[row.Group]; ok {
				v.Counts[row.Group]++
			}
			return nil
		}); err != nil {
			return err
		}
		if in.Action != "group.list" {
			available, err := s.PopulationGenerations(v.Revision)
			if err != nil {
				return err
			}
			rules := c.Rules(groups[0])
			v.Timeline = describePopulationPeriods(groups[0], rules, v.At, available)
			v.Findings = decision.AuditPopulation(rules, v.At, available)
			for _, r := range rules.Restrictions {
				if r.Group == "" || r.Group == groupID {
					v.Restrictions = append(v.Restrictions, r)
				}
			}
			v.Exceptions = rules.Exceptions
			v.Assumptions = append(v.Assumptions, "Windows describe configured permissions. Evaluate the exact operation for a subject and issuer.")
		}
		return page.finish(v, len(groups))
	case "group.search":
		return page.search(ctx, s, in, v, groupID)
	case "policy.evaluate":
		if groupID == "" || in.Cursor != "" {
			return registry.ErrInvalid
		}
		return page.simulate(ctx, s, c, groups[0], in, v)
	case "policy.audit":
		available, err := s.PopulationGenerations(v.Revision)
		if err != nil {
			return err
		}
		if err := page.include(available); err != nil {
			return err
		}
		var findings []decision.PolicyFinding
		for _, g := range groups {
			if err := ctx.Err(); err != nil {
				return err
			}
			rules := c.Rules(g)
			for _, f := range decision.AuditPopulation(rules, v.At, available) {
				if f.Group == "" {
					f.Group = g.ID.String()
				}
				findings = append(findings, f)
			}
		}
		return populationSlice(page, v, findings, &v.Findings)
	case "crypto.summary", "crypto.inventory", "crypto.impact":
		return page.exposure(ctx, s, c, groups, groupID, in, v)
	case "restriction.list":
		var items []decision.Restriction
		for _, r := range c.Restrictions {
			if (in.Name == "" || in.Name == r.ID) && (groupID == "" || r.Group == "" || r.Group == groupID) {
				items = append(items, r)
			}
		}
		return populationSlice(page, v, items, &v.Restrictions)
	case "exception.list":
		var items []decision.Exemption
		if in.Select.Thumbprint != "" {
			if _, err := decision.CompileSelection(in.Select, v.At); err != nil {
				return registry.ErrInvalid
			}
		}
		for _, e := range c.Exceptions {
			if (in.Name == "" || in.Name == e.ID) && (groupID == "" || e.Group == "" || e.Group == groupID) &&
				(in.Select.Thumbprint == "" || strings.EqualFold(in.Select.Thumbprint, e.PredecessorSHA256)) {
				items = append(items, e)
			}
		}
		return populationSlice(page, v, items, &v.Exceptions)
	default:
		return registry.ErrInvalid
	}
}

func (p *populationPage) search(ctx context.Context, s *registry.Store, in PopulationRequest, v *PopulationView, groupID string) error {
	var matcher *decision.SelectionMatcher
	if in.Select != (decision.SelectionFilter{}) {
		var err error
		matcher, err = decision.CompileSelection(in.Select, v.At)
		if err != nil {
			return registry.ErrInvalid
		}
	}
	count := 0
	err := p.scan(ctx, s, v, groupID, func(m registry.CertificateMembership, row decision.InventoryRow) error {
		if matcher != nil {
			match, err := matcher.Match(row)
			if err != nil {
				return registry.ErrInvalid
			}
			if !match {
				return nil
			}
		}
		if count >= p.offset && count-p.offset < p.limit {
			v.Members = append(v.Members, m)
		}
		count++
		return nil
	})
	if err != nil {
		return err
	}
	if matcher != nil {
		report, err := matcher.Finish()
		if err != nil && !errors.Is(err, decision.ErrSelection) {
			return err
		}
		v.Selection = &report
		if err != nil {
			// A diagnostic contains no partial selectable membership.
			v.Members = nil
			v.Assumptions = append(v.Assumptions, "Selection incomplete. Resolve all unknown fingerprints and invalid rows before preparing a plan.")
			return p.finish(v, 0)
		}
	}
	return p.finish(v, count)
}

func (p *populationPage) exposure(ctx context.Context, s *registry.Store, c registry.PopulationCatalog, groups []registry.CertificateGroup,
	groupID string, in PopulationRequest, v *PopulationView) error {
	var matcher *decision.SelectionMatcher
	if in.Select != (decision.SelectionFilter{}) {
		var err error
		matcher, err = decision.CompileSelection(in.Select, v.At)
		if err != nil {
			return registry.ErrInvalid
		}
		v.Assumptions = append(v.Assumptions, "Certificate counts cover the selection. Future bounds include all policies within the requested group scope.")
	}
	inventory := in.Action == "crypto.inventory"
	var subject decision.Algorithm
	report := decision.NewExposureReport(v.At)
	if in.Algorithm != "" {
		alg, err := decision.ParsePopulationAlgorithm(in.Algorithm)
		if err != nil {
			return registry.ErrInvalid
		}
		if inventory {
			subject = alg
			v.Assumptions = append(v.Assumptions, "The algorithm filter selects the exact subject key profile. Future bounds cover the group policy.")
		} else {
			report, err = decision.NewProfileExposureReport(v.At, alg)
			if err != nil {
				return registry.ErrInvalid
			}
			v.Assumptions = append(v.Assumptions, "The algorithm filter reports matches, including components. A match alone does not establish compromise.")
		}
	}
	limit := p.limit
	if in.Action == "crypto.summary" {
		limit = 0
	}
	if err := report.RetainCertificatePage(p.offset, limit, IssuerPlanImportLimit, inventory); err != nil {
		return registry.ErrInvalid
	}
	for _, g := range groups {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := report.ObserveGroup(g.ID.String(), c.Rules(g)); err != nil {
			return registry.ErrStore
		}
	}
	if err := p.scan(ctx, s, v, groupID, func(_ registry.CertificateMembership, row decision.InventoryRow) error {
		if subject != (decision.Algorithm{}) && row.Subject != subject {
			return nil
		}
		if matcher != nil {
			matched, err := matcher.Match(row)
			if err != nil {
				return registry.ErrInvalid
			}
			if !matched {
				return nil
			}
		}
		if err := report.Add(row); err != nil {
			if errors.Is(err, decision.ErrInventoryPageSize) {
				return err
			}
			return registry.ErrStore
		}
		return nil
	}); err != nil {
		return err
	}
	if matcher != nil {
		detail, err := matcher.Finish()
		v.Selection = &detail
		if err != nil {
			v.Assumptions = append(v.Assumptions, "Selection incomplete. No totals are returned for a partial list.")
			return p.finish(v, 0)
		}
	}
	summary := report.Result(true)
	v.Summary = &summary
	if in.Action == "crypto.summary" {
		return p.finish(v, 0)
	}
	total := summary.Rows
	if inventory {
		total = summary.Total
	}
	if _, _, err := p.bounds(total); err != nil {
		return err
	}
	items, err := report.Page(p.offset, p.limit)
	if err != nil {
		return registry.ErrInvalid
	}
	if inventory {
		v.Inventory = items
	} else {
		v.Exposure = items
	}
	return p.finish(v, total)
}

func (p *populationPage) simulate(ctx context.Context, s *registry.Store, c registry.PopulationCatalog, g registry.CertificateGroup,
	in PopulationRequest, v *PopulationView) error {
	if in.Operation != decision.Issue && in.Operation != decision.Renew && in.Operation != decision.Rekey ||
		(in.Select.Thumbprint == "") == (in.Facts == nil) || in.Select.CSV != "" || in.Select.Expression != "" ||
		in.Subject != (decision.Algorithm{}) && (in.Operation != decision.Rekey || in.Facts != nil) {
		return registry.ErrInvalid
	}
	rev, err := s.CurrentRevision()
	if err != nil {
		return err
	}
	var facts decision.PopulationFacts
	var member registry.CertificateMembership
	if in.Facts != nil {
		facts = *in.Facts
		if facts.Group != "" && facts.Group != g.ID.String() || facts.Operation != "" && facts.Operation != in.Operation {
			return registry.ErrInvalid
		}
		v.Assumptions = append(v.Assumptions, "Hypothetical facts are supplied for simulation only. The authority supplies the evaluation instant and issuer profile.")
	} else {
		var err error
		facts, member, err = p.simulationLeaf(ctx, s, in, v, g)
		if err != nil {
			return err
		}
	}
	facts.Group = g.ID.String()
	facts.Operation = in.Operation
	facts.Now = v.At
	v.Assumptions = append(v.Assumptions, "Only population constraints are evaluated. No proof, provider readiness, issuer binding or base authorization is inferred.")
	if g.State == registry.GroupArchived || g.State != registry.GroupActive && in.Operation == decision.Issue {
		v.Decision = &decision.PopulationDecision{Group: facts.Group, Operation: in.Operation, At: v.At, Reason: "GROUP_DENIED"}
		return nil
	}
	rules := c.Rules(g)
	window := rules.RoutingWindow(in.Operation, v.At, facts.PreviousGeneration)
	window.Subject = facts.Subject
	if window.Reason != "" {
		v.Decision = &window
		return nil
	}
	if window.Generation != [16]byte{} {
		if in.Facts != nil && facts.Generation != [16]byte{} && facts.Generation != window.Generation {
			window.Reason = "ISSUER_UNAVAILABLE"
			v.Decision = &window
			return nil
		}
		facts.Generation = window.Generation
	}
	signer, targetPath, err := s.PopulationSignerAndPath(v.Revision, rev, facts.Generation)
	if errors.Is(err, registry.ErrMissing) {
		window.Reason = "ISSUER_UNAVAILABLE"
		v.Decision = &window
		return nil
	}
	if err != nil {
		return err
	}
	facts.Signer = signer
	facts.Uses = append(slices.DeleteFunc(slices.Clone(facts.Uses), func(u decision.CryptoUse) bool {
		return u.Role == decision.ChainSignature || u.Role == decision.TrustAnchor
	}), targetPath...)
	result := decision.EvaluatePopulation(facts, rules)
	if result.Allowed() && in.Operation == decision.Rekey && g.Policy != nil && g.Policy.ReturnToOriginOnCompliantRekey {
		if member.Origin == uuid.Nil {
			result.Reason = "RETURN_TARGET_DENIED"
			v.Assumptions = append(v.Assumptions, "Return requires a verified predecessor and origin.")
		} else if member.Origin != g.ID {
			origin, err := c.Resolve(member.Origin.String())
			if err != nil || origin.State != registry.GroupActive {
				result.Reason = "RETURN_TARGET_DENIED"
			} else {
				result, _ = decision.EvaluateRekeyReturn(facts, rules, c.Rules(origin), member.Origin.String())
			}
		}
	}
	v.Decision = &result
	return nil
}

func (p *populationPage) simulationLeaf(ctx context.Context, s *registry.Store, in PopulationRequest, v *PopulationView, g registry.CertificateGroup) (decision.PopulationFacts, registry.CertificateMembership, error) {
	var facts decision.PopulationFacts
	var member registry.CertificateMembership
	matcher, err := decision.CompileSelection(in.Select, v.At)
	if err != nil {
		return facts, member, registry.ErrInvalid
	}
	err = p.scan(ctx, s, v, g.ID.String(), func(m registry.CertificateMembership, row decision.InventoryRow) error {
		ok, err := matcher.Match(row)
		if err != nil {
			return registry.ErrInvalid
		}
		if !ok {
			return nil
		}
		seconds, err := row.LifetimeSeconds(v.At)
		if err != nil {
			return registry.ErrStore
		}
		member = m
		id, err := uuid.Parse(row.Generation)
		if err != nil {
			return registry.ErrStore
		}
		facts.Generation = id
		facts.Subject = row.Subject
		facts.NotBefore = v.At.Truncate(time.Second)
		facts.NotAfter = time.Unix(facts.NotBefore.Unix()+seconds, 0).UTC()
		if in.Operation != decision.Issue {
			facts.PreviousGeneration = id
			facts.PredecessorSHA256 = hex.EncodeToString(m.Fingerprint[:])
			facts.Uses = append(facts.Uses, decision.CryptoUse{Role: decision.HolderProof, Algorithm: row.Subject, Generation: row.Generation})
		}
		if in.Operation == decision.Rekey && in.Subject != (decision.Algorithm{}) {
			facts.Subject = in.Subject
		}
		if row.Revoked && in.Operation != decision.Issue {
			return registry.ErrConflict
		}
		return nil
	})
	if err != nil {
		return facts, member, err
	}
	if _, err := matcher.Finish(); err != nil {
		return facts, member, registry.ErrMissing
	}
	v.Assumptions = append(v.Assumptions, "Using the certificate's lifetime starting at the chosen instant, subject to population ceilings. The subject profile is unchanged unless a rekey profile is supplied.")
	return facts, member, nil
}
