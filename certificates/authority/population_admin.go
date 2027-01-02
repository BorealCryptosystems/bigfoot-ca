// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"context"
	"encoding/hex"
	"errors"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/google/uuid"
)

func populationDigest(raw string) (registry.Digest, error) {
	var d registry.Digest
	if len(raw) != 64 || strings.ToLower(raw) != raw {
		return d, registry.ErrInvalid
	}
	if _, err := hex.Decode(d[:], []byte(raw)); err != nil || d == (registry.Digest{}) {
		return registry.Digest{}, registry.ErrInvalid
	}
	return d, nil
}

func populationRights(g IssuerAdminGrant, in PopulationRequest) bool {
	if !g.ReadPopulations {
		return false
	}
	switch in.Action {
	case "plan.list", "plan.show", "group.list", "group.show", "group.history", "group.search", "policy.show", "policy.timeline", "restriction.list", "exception.list":
		return true
	case "crypto.summary", "crypto.impact", "policy.evaluate", "policy.audit":
		return g.SimulatePopulations
	case "plan.approve":
		return g.ApprovePopulations
	case "plan.apply":
		return g.ActivatePopulations
	case "group.split", "group.merge", "group.move":
		return g.ProposePopulations && g.MovePopulations
	case "exception.set", "exception.revoke":
		return g.ProposePopulations && g.ExemptPopulations
	default:
		return g.ProposePopulations && (!in.Emergency || g.EmergencyPopulations)
	}
}

// Population authenticates a single administrative action. Proposals,
// approvals and activations have distinct rights and durable outcomes.
func (m *IssuerAdministration) Population(ctx context.Context, in PopulationRequest) (PopulationView, error) {
	var empty PopulationView
	g, err := m.principal(ctx, true)
	if err != nil || !populationRights(g, in) {
		return empty, ErrIssuerPermission
	}
	if !validPopulationFields(in) || in.Limit < 0 || in.Limit > 1000 || in.Emergency && in.Action != "restriction.set" || !in.At.IsZero() && in.At.Nanosecond() != 0 {
		return empty, registry.ErrInvalid
	}
	if in.Limit == 0 {
		in.Limit = 100
	}
	s := m.runtime.owner.store
	base, c, err := s.CertificateGroups()
	if err != nil {
		return empty, err
	}
	v := PopulationView{Action: in.Action, Authority: c.Authority, Revision: base, At: s.PopulationTime().Truncate(time.Second)}
	actor := g.actor()
	who := hex.EncodeToString(actor[:])
	switch in.Action {
	case "group.list", "group.show", "group.search", "policy.show", "policy.timeline", "policy.audit", "policy.evaluate", "crypto.summary", "crypto.impact", "restriction.list", "exception.list":
		if !in.At.IsZero() {
			v.At = in.At.UTC()
		}
		err = populationReport(ctx, s, c, in, &v)
	case "group.history", "plan.list", "plan.show", "plan.approve", "plan.apply":
		err = m.populationPlanAction(ctx, c, in, &v, who, g)
	default:
		if !in.At.IsZero() || in.Cursor != "" || in.Fingerprint != "" {
			return empty, registry.ErrInvalid
		}
		var p registry.PopulationPlan
		p, err = populationProposal(ctx, s, c, in, &v, who)
		if err == nil {
			ref := p.Fingerprint()
			v.Fingerprint = hex.EncodeToString(ref[:])
			err = m.populationPlanAction(ctx, c, PopulationRequest{Action: "plan.show", Fingerprint: v.Fingerprint, Limit: in.Limit}, &v, who, g)
		}
	}
	if err != nil {
		if errors.Is(err, decision.ErrSelection) || errors.Is(err, decision.ErrPopulationRules) {
			return empty, registry.ErrInvalid
		}
		return empty, err
	}
	return v, nil
}

func (m *IssuerAdministration) populationPlanAction(ctx context.Context, c registry.PopulationCatalog, in PopulationRequest, v *PopulationView, actor string, g IssuerAdminGrant) error {
	s := m.runtime.owner.store
	offset := 0
	if in.Cursor != "" {
		n, err := strconv.ParseUint(in.Cursor, 10, 30)
		if err != nil || n == 0 || in.Action == "plan.approve" || in.Action == "plan.apply" {
			return registry.ErrInvalid
		}
		offset = int(n)
	}
	if in.Action == "group.history" || in.Action == "plan.list" {
		var group uuid.UUID
		var fp registry.Digest
		if in.Group != "" {
			source, err := c.Resolve(in.Group)
			if err != nil {
				return err
			}
			group = source.ID
		}
		if in.Select.Thumbprint != "" {
			var err error
			fp, err = populationDigest(in.Select.Thumbprint)
			if err != nil {
				return err
			}
		}
		records, moves, more, err := s.PopulationHistory(ctx, v.Revision, in.Action == "plan.list", group, fp, offset, in.Limit)
		if err != nil {
			return err
		}
		v.Plans, v.Moves = records, moves
		if more {
			v.Cursor = strconv.Itoa(offset + in.Limit)
		}
		return nil
	}
	ref, err := populationDigest(in.Fingerprint)
	if err != nil {
		return err
	}
	review, err := s.PopulationReview(ctx, ref, offset, in.Limit)
	if err != nil {
		return err
	}
	if in.Action != "plan.show" {
		if review.Plan.Emergency && !g.EmergencyPopulations || review.Plan.Count != 0 && !g.MovePopulations || !reflect.DeepEqual(review.Before.Exceptions, review.After.Exceptions) && !g.ExemptPopulations {
			return ErrIssuerPermission
		}
		if in.Action == "plan.approve" {
			for _, e := range review.After.Exceptions {
				if !unchangedException(review.Before, e) && e.Approver != actor {
					return ErrIssuerPermission
				}
			}
			err = s.ApprovePopulation(ctx, ref, actor)
		} else {
			v.Revision, err = m.runtime.owner.guard.ActivatePopulation(ctx, s, ref, actor)
		}
		if err != nil {
			return err
		}
		review, err = s.PopulationReview(ctx, ref, offset, in.Limit)
		if err != nil {
			return err
		}
	}
	v.Plan = &review.Plan
	v.Before = &review.Before
	v.Fingerprint = in.Fingerprint
	v.Groups = review.After.Groups
	v.Restrictions = review.After.Restrictions
	v.Exceptions = review.After.Exceptions
	v.Approval, v.Activation = review.Approved, review.Activated
	v.Moves = review.Moves
	if review.More {
		v.Cursor = strconv.Itoa(offset + in.Limit)
	}
	if in.Action == "plan.show" {
		available, err := s.PopulationGenerations(v.Revision)
		if err != nil {
			return err
		}
		for _, group := range review.After.Groups {
			v.Findings = append(v.Findings, decision.AuditPopulation(review.After.Rules(group), v.At, available)...)
		}
	}
	return nil
}

func unchangedException(c registry.PopulationCatalog, e decision.Exemption) bool {
	for _, old := range c.Exceptions {
		if old == e {
			return true
		}
	}
	return false
}

// validPopulationFields rejects conflicting selectors. An unrelated field
// must never turn a narrowly scoped request into a broader action.
func validPopulationFields(in PopulationRequest) bool {
	allowed := ""
	switch in.Action {
	case "group.create":
		allowed = "Name Description Access Reason"
	case "group.list", "plan.list":
		allowed = "Cursor"
	case "group.show", "policy.show", "policy.timeline", "policy.audit":
		allowed = "Group Cursor At"
	case "group.search", "crypto.summary", "crypto.impact":
		allowed = "Group Cursor At Select Algorithm"
	case "group.update":
		allowed = "Group Access Description Reason"
	case "group.rename", "group.clone":
		allowed = "Group Name Reason"
	case "group.enable", "group.disable", "group.archive", "group.delete", "policy.clear":
		allowed = "Group Reason"
	case "group.move", "group.split":
		allowed = "From To Select Reason"
	case "group.merge":
		allowed = "Groups To Reason"
	case "group.history":
		allowed = "Group Select Cursor"
	case "policy.set":
		allowed = "Group Policy Reason"
	case "policy.remove-profile":
		allowed = "Groups Algorithm Subject Reason"
	case "policy.evaluate":
		allowed = "Group At Operation Facts Select Algorithm Subject"
	case "restriction.list", "exception.list":
		allowed = "Group Name At Cursor"
		if in.Action == "exception.list" {
			allowed += " Select"
		}
	case "restriction.set":
		allowed = "Restriction Emergency Reason"
	case "exception.set":
		allowed = "Exception Reason"
	case "restriction.remove", "exception.revoke":
		allowed = "Name Reason"
	case "plan.show":
		allowed = "Fingerprint Cursor"
	case "plan.approve", "plan.apply":
		allowed = "Fingerprint"
	default:
		return false
	}
	if (in.Action == "group.history" || in.Action == "exception.list") && (in.Select.Expression != "" || in.Select.CSV != "") {
		return false
	}
	if in.Action == "group.search" && in.Algorithm != "" {
		return false
	}
	permitted := " Action Limit " + allowed + " "
	fields := reflect.ValueOf(in)
	for i := 0; i < fields.NumField(); i++ {
		if !fields.Field(i).IsZero() && !strings.Contains(permitted, " "+fields.Type().Field(i).Name+" ") {
			return false
		}
	}
	return true
}
