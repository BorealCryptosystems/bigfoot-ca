// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"errors"
	"net/http"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/google/uuid"
)

func (c *AdminClient) issuerPlanCall(ctx context.Context, method, route, name string, id uuid.UUID, input any) (*authority.IssuerPlanView, error) {
	if !safePlanName(name) {
		return nil, errors.New("invalid issuer plan name")
	}
	var v authority.IssuerPlanView
	if err := c.issuerAdminCall(ctx, method, route, nil, input, &v); err != nil {
		return nil, err
	}
	valid := v.Name == name && v.Intent.Name == name && v.ID != uuid.Nil && (id == uuid.Nil || id == v.ID) && v.Authority != uuid.Nil && issuerAdminCounter(v.Epoch) && issuerAdminCounter(v.Base) && issuerAdminDigest(v.Previous)
	switch v.State {
	case "reserved":
		valid = valid && v.Version == 0 && v.Revision == 0 && v.Candidate == "" && v.Fingerprint == "" && !v.Adopted && len(v.CSR) == 0 && input == nil
	case "awaiting-import":
		valid = valid && len(v.CSR) > 0 && issuerAdminDigest(v.Anchor) && issuerAdminDigest(v.PublicKey) && v.Version == 0 && v.Revision == 0 && v.Fingerprint == "" && v.Candidate == ""
	case "review", "approved", "waiting-replicas", "committed", "stale":
		valid = valid && issuerAdminDigest(v.Evidence) && len(v.Obligations) > 0 && (v.Candidate == "" && v.Decision == "" || issuerAdminDigest(v.Candidate) && issuerAdminDigest(v.Decision)) && issuerAdminCounter(v.Version) && issuerAdminDigest(v.Fingerprint) && v.Before != nil && v.After != nil && v.Before.Candidate == v.Previous && v.Before.Authority == v.Authority && v.After.Authority == v.Authority && v.Before.Revision == v.Base && v.After.Revision == v.Base+1 && v.After.Epoch == v.Epoch && v.Before.Epoch == v.Epoch
		if v.State == "committed" {
			valid = valid && v.Revision == v.Base+1 && issuerAdminDigest(v.Candidate)
		} else {
			valid = valid && v.Revision == 0 && !v.Adopted
		}
	default:
		valid = false
	}
	switch x := input.(type) {
	case authority.IssuerPlanRequest:
		valid = valid && v.Intent == x
	case authority.IssuerPlanApproval:
		valid = valid && v.Version == x.Version && v.Fingerprint == x.Fingerprint && (v.State == "committed" || v.State == "approved" && v.Intent.SameDN && len(x.Transfer) == 0 && issuerAdminDigest(v.Authorization) && len(v.DraftCRL) > 0 && issuerAdminDigest(v.Candidate) || v.State == "waiting-replicas" && v.Required != nil && v.LocalReplica != "" && issuerAdminDigest(v.Candidate))
	case authority.IssuerPlanImport:
		if len(v.Rehearsal) > 0 {
			valid = valid && v.Intent.SameDN && v.Version == x.Version && len(x.Continuity) > 0
		} else {
			valid = valid && (v.Version == x.Version+1 || v.Version == x.Version) && v.Version > 0
		}
	}
	if !valid {
		err := errors.New("issuer plan response does not match operation")
		if method == http.MethodPost {
			return nil, unknownIssuerAdminOutcome(err)
		}
		return nil, err
	}
	return &v, nil
}

func (c *AdminClient) CreateIssuerPlanWithContext(ctx context.Context, in authority.IssuerPlanRequest) (*authority.IssuerPlanView, error) {
	return c.issuerPlanCall(ctx, http.MethodPost, "issuer-plans", in.Name, uuid.Nil, in)
}

func (c *AdminClient) GetIssuerPlanWithContext(ctx context.Context, name string) (*authority.IssuerPlanView, error) {
	return c.issuerPlanCall(ctx, http.MethodGet, "issuer-plans/"+name, name, uuid.Nil, nil)
}

func (c *AdminClient) ImportIssuerPlanWithContext(ctx context.Context, id uuid.UUID, in authority.IssuerPlanImport) (*authority.IssuerPlanView, error) {
	if id == uuid.Nil || len(in.Chain) < 2 || len(in.ParentCRL) == 0 {
		return nil, errors.New("invalid issuer plan import")
	}
	return c.issuerPlanCall(ctx, http.MethodPost, "issuer-plans/"+id.String()+"/import", in.Name, id, in)
}

func (c *AdminClient) ApplyIssuerPlanWithContext(ctx context.Context, id uuid.UUID, in authority.IssuerPlanApproval) (*authority.IssuerPlanView, error) {
	if id == uuid.Nil || !issuerAdminCounter(in.Version) || !issuerAdminDigest(in.Fingerprint) {
		return nil, errors.New("invalid issuer plan approval")
	}
	return c.issuerPlanCall(ctx, http.MethodPost, "issuer-plans/"+id.String()+"/apply", in.Name, id, in)
}
