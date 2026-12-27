// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"encoding/hex"
	"errors"
	"math"
	"math/big"
	"net/http"
	"net/url"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/google/uuid"
)

// IssuerRevisionRequest selects a candidate staged locally on the server.
// References are public, canonical UUID/SHA-256 strings. Counters are positive
// integers bounded to MaxInt64. No key, path or policy can be supplied here.
type IssuerRevisionRequest struct {
	Authority        string `json:"authority"`
	Epoch            uint64 `json:"epoch"`
	ExpectedRevision uint64 `json:"expectedRevision"`
	Candidate        string `json:"candidate"`
}

func (r IssuerRevisionRequest) Validate() error {
	if !issuerAdminID(r.Authority) || !issuerAdminCounter(r.Epoch) || !issuerAdminCounter(r.ExpectedRevision) || !issuerAdminDigest(r.Candidate) {
		return errors.New("invalid issuer revision selection")
	}
	return nil
}

// IssuerRevisionResult identifies the revision actually activated.
type IssuerRevisionResult struct {
	Revision  uint64 `json:"revision"`
	Candidate string `json:"candidate"`
}

// KeyCompromiseRequest declares public subject-key material already known to
// the selected issuance. KeyVersion may be zero. An optional component must
// be a canonical SHA-256 digest; this is not a CA-key compromise operation.
type KeyCompromiseRequest struct {
	ID              string `json:"id"`
	Authority       string `json:"authority"`
	Epoch           uint64 `json:"epoch"`
	Revision        uint64 `json:"revision"`
	IssuanceID      string `json:"issuanceId"`
	KeySHA256       string `json:"keySHA256"`
	ComponentSHA256 string `json:"componentSHA256,omitempty"`
	KeyVersion      uint64 `json:"keyVersion"`
}

func (r KeyCompromiseRequest) Validate() error {
	if !issuerAdminID(r.ID) || !issuerAdminID(r.Authority) || !issuerAdminID(r.IssuanceID) ||
		!issuerAdminCounter(r.Epoch) || !issuerAdminCounter(r.Revision) || r.KeyVersion > math.MaxInt64 ||
		!issuerAdminDigest(r.KeySHA256) || r.ComponentSHA256 != "" && !issuerAdminDigest(r.ComponentSHA256) {
		return errors.New("invalid subject-key compromise declaration")
	}
	return nil
}

// KeyCompromiseResult proves recording, not revocation or CRL publication.
type KeyCompromiseResult struct {
	ID       string `json:"id"`
	Recorded bool   `json:"recorded"`
}

func issuerAdminID(s string) bool {
	id, err := uuid.Parse(s)
	return err == nil && id != uuid.Nil && id.String() == s
}

func issuerAdminDigest(s string) bool {
	if len(s) != 64 || s != strings.ToLower(s) {
		return false
	}
	b, err := hex.DecodeString(s)
	return err == nil && strings.Trim(s, "0") != "" && len(b) == 32
}

func issuerAdminCounter(n uint64) bool { return n > 0 && n <= math.MaxInt64 }

// GetIssuerRevisionWithContext reads the public revision projection. Empty
// generation omits certificate DER; one canonical generation selects its path.
// Cancellation is honored; neither reads nor mutations in this API retry.
func (c *AdminClient) GetIssuerRevisionWithContext(ctx context.Context, generation string) (*authority.RevisionView, error) {
	if err := adminRequestContext(ctx); err != nil {
		return nil, err
	}
	q := url.Values{}
	if generation != "" {
		if !issuerAdminID(generation) {
			return nil, errors.New("invalid issuer generation")
		}
		q.Set("generation", generation)
	}
	var out authority.RevisionView
	if err := c.issuerAdminCall(ctx, http.MethodGet, "issuer-revisions/current", q, nil, &out); err != nil {
		return nil, err
	}
	if !validIssuerRevisionView(out) || generation != "" && (len(out.Issuers) != 1 || out.Issuers[0].Generation.String() != generation) {
		return nil, errors.New("invalid issuer revision response")
	}
	return &out, nil
}

// ValidateIssuerRevisionWithContext checks a locally staged candidate without
// activating it. The response identifies the proposed next revision.
func (c *AdminClient) ValidateIssuerRevisionWithContext(ctx context.Context, in IssuerRevisionRequest) (*authority.RevisionView, error) {
	if err := adminRequestContext(ctx); err != nil {
		return nil, err
	}
	if err := in.Validate(); err != nil {
		return nil, err
	}
	var out authority.RevisionView
	if err := c.issuerAdminCall(ctx, http.MethodPost, "issuer-revisions/validate", nil, in, &out); err != nil {
		return nil, err
	}
	if !validIssuerRevisionView(out) || out.Authority.String() != in.Authority || out.Epoch != in.Epoch || out.Revision != in.ExpectedRevision+1 || out.Candidate != in.Candidate {
		return nil, errors.New("issuer revision preview does not match selection")
	}
	return &out, nil
}

func validIssuerRevisionView(v authority.RevisionView) bool {
	return v.Authority != uuid.Nil && issuerAdminCounter(v.Epoch) && issuerAdminCounter(v.Revision) && issuerAdminDigest(v.Candidate) && issuerAdminDigest(v.Policy)
}

// ActivateIssuerRevisionWithContext sends one activation request. On transport
// loss or an unreadable result, observe current state; never repeat the POST.
// A cleanup failure reports its revision in IssuerActivationCleanupError.
func (c *AdminClient) ActivateIssuerRevisionWithContext(ctx context.Context, in IssuerRevisionRequest) (*IssuerRevisionResult, error) {
	if err := adminRequestContext(ctx); err != nil {
		return nil, err
	}
	if err := in.Validate(); err != nil {
		return nil, err
	}
	var out IssuerRevisionResult
	err := c.issuerAdminCall(ctx, http.MethodPost, "issuer-revisions/activate", nil, in, &out)
	if err != nil {
		var outcome *IssuerActivationCleanupError
		if errors.As(err, &outcome) && (outcome.Activated.Revision != in.ExpectedRevision+1 || outcome.Activated.Candidate != in.Candidate) {
			return nil, unknownIssuerAdminOutcome(errors.New("activated revision does not match selection"))
		}
		return nil, err
	}
	if !issuerAdminCounter(out.Revision) || out.Revision != in.ExpectedRevision+1 || out.Candidate != in.Candidate {
		return nil, unknownIssuerAdminOutcome(errors.New("activation response does not match selection"))
	}
	return &out, nil
}

// DeclareKeyCompromiseWithContext records one subject-key declaration. It does
// not revoke certificates. A lost response must be resolved by observation.
func (c *AdminClient) DeclareKeyCompromiseWithContext(ctx context.Context, in KeyCompromiseRequest) (*KeyCompromiseResult, error) {
	if err := adminRequestContext(ctx); err != nil {
		return nil, err
	}
	if err := in.Validate(); err != nil {
		return nil, err
	}
	var out KeyCompromiseResult
	if err := c.issuerAdminCall(ctx, http.MethodPost, "key-compromises", nil, in, &out); err != nil {
		return nil, err
	}
	if out.ID != in.ID || !out.Recorded {
		return nil, unknownIssuerAdminOutcome(errors.New("compromise receipt does not match declaration"))
	}
	return &out, nil
}

// GetKeyImpactsWithContext reads at most one server-bounded page (32 items).
// Cursor is opaque and scoped to this authenticated caller and observation.
// Pass it explicitly for the next page; no automatic pagination/restart occurs.
func (c *AdminClient) GetKeyImpactsWithContext(ctx context.Context, incident, issuance, cursor string) (*authority.ImpactPage, error) {
	if err := adminRequestContext(ctx); err != nil {
		return nil, err
	}
	if !issuerAdminID(incident) || !issuerAdminID(issuance) {
		return nil, errors.New("invalid impact reference")
	}
	q := url.Values{"issuanceId": {issuance}}
	if cursor != "" {
		q.Set("cursor", cursor)
	}
	if len(q.Encode()) > 4096 {
		return nil, errors.New("impact query exceeds server limit")
	}
	var out authority.ImpactPage
	if err := c.issuerAdminCall(ctx, http.MethodGet, "key-impacts/"+incident, q, nil, &out); err != nil {
		return nil, err
	}
	if len(out.Items) > 32 || len(out.Cursor) > 4096 {
		return nil, errors.New("impact page exceeds server limits")
	}
	for _, item := range out.Items {
		if item.Issuance == uuid.Nil || item.Generation == uuid.Nil || !issuerAdminSerial(item.Serial) || item.Fingerprint != "" && !issuerAdminDigest(item.Fingerprint) {
			return nil, errors.New("invalid impact item")
		}
	}
	return &out, nil
}

// GetIssuanceStatusWithContext observes an issuance in the caller's authorized
// scope. It returns no certificate DER or credential and grants no signing right.
func (c *AdminClient) GetIssuanceStatusWithContext(ctx context.Context, id string) (*authority.IssuanceView, error) {
	if err := adminRequestContext(ctx); err != nil {
		return nil, err
	}
	if !issuerAdminID(id) {
		return nil, errors.New("invalid issuance reference")
	}
	var out authority.IssuanceView
	if err := c.issuerAdminCall(ctx, http.MethodGet, "issuances/"+id+"/status", nil, nil, &out); err != nil {
		return nil, err
	}
	if out.Issuance.String() != id || out.Authority == uuid.Nil || out.Generation == uuid.Nil || !issuerAdminCounter(out.Epoch) || !issuerAdminCounter(out.Revision) || !issuerAdminDigest(out.Key) ||
		!issuerAdminSerial(out.Serial) || out.KeyVersion > math.MaxInt64 || out.Fingerprint != "" && !issuerAdminDigest(out.Fingerprint) ||
		out.Covered && (!out.Revoked || out.ListNumber == "") || (out.ListNumber == "") != (out.ListSHA256 == "") ||
		out.ListNumber != "" && (!issuerAdminSerial(out.ListNumber) || !issuerAdminDigest(out.ListSHA256)) {
		return nil, errors.New("invalid issuance status response")
	}
	switch out.State {
	case registry.EffectReserved, registry.EffectUncertain, registry.EffectIsolated, registry.EffectIssued, registry.EffectRejected:
	default:
		return nil, errors.New("unknown issuance effect state")
	}
	switch out.Delivery {
	case registry.DeliveryPending, registry.DeliveryRecorded, registry.DeliverySuspended:
	default:
		return nil, errors.New("unknown issuance delivery state")
	}
	return &out, nil
}

func issuerAdminSerial(s string) bool {
	if len(s) == 0 || len(s) > 48 || s[0] == '0' {
		return false
	}
	n, ok := new(big.Int).SetString(s, 10)
	return ok && n.Sign() > 0 && n.BitLen() <= 159 && n.String() == s
}
