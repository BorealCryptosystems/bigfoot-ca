// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"math"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
)

// IssuerContinuityFile contains only public material. Request identifies the
// predecessor and isolated successor. Inspect may omit Proposal to compute the
// target path and scope first. A subsequent inspection computes the digest of
// the complete Proposal for the independently collected Proof. Preparation
// requires both. These nested values retain the registry's JSON representation.
// The caller authenticates the operator, client reports and exclusion evidence;
// nonzero digests alone do not establish their provenance or authority.
type IssuerContinuityFile struct {
	Request  registry.ContinuityRequest `json:"request"`
	Proposal *registry.Proposal         `json:"proposal,omitempty"`
	Proof    *registry.ContinuityProof  `json:"proof,omitempty"`
}

// IssuerContinuityInspection identifies the exact document and proposed target.
// Candidate is absent until a complete proposal is supplied. These references
// alone establish neither admitted evidence nor signing or activation rights.
type IssuerContinuityInspection struct {
	Document  registry.Digest  `json:"document"`
	Target    registry.Path    `json:"target"`
	Scope     registry.Digest  `json:"scope"`
	Candidate *registry.Digest `json:"candidate,omitempty"`
}

// InspectIssuerContinuity computes public references without reserving a name
// or checking the external proof. The stopped registry and files, including
// their ancestors, must remain under exclusive operator control. The caller
// owns store and its closure. maxBytes is a positive limit for the whole JSON
// file; context cancellation is checked between synchronous registry calls.
func InspectIssuerContinuity(ctx context.Context, store *registry.Store, filename string, maxBytes int) (IssuerContinuityInspection, error) {
	_, result, err := readIssuerContinuity(ctx, store, filename, maxBytes)
	return result, err
}

// PrepareIssuerContinuity validates and archives an approved continuity
// dossier, without invoking a signer, publishing a CRL or changing the active
// revision. approved is SHA-256 of the exact independently reviewed file; it
// pins its bytes but does not replace the caller's authorization or custody.
// Retain the document and external reports. After any error, including lost
// output or cancellation, use CheckIssuerContinuity to observe the original
// dossier instead of inferring that no write occurred. No retry is performed.
func PrepareIssuerContinuity(ctx context.Context, store *registry.Store, filename string, maxBytes int, approved registry.Digest) (IssuerContinuityInspection, error) {
	doc, result, err := readIssuerContinuity(ctx, store, filename, maxBytes)
	if err != nil {
		return result, err
	}
	if approved == (registry.Digest{}) || approved != result.Document || result.Candidate == nil ||
		doc.Proof == nil || doc.Proof.Candidate != *result.Candidate {
		return result, ErrIssuerServiceFile
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	// A completed current dossier is read through Check, not prepared again.
	if err := store.RecheckContinuity(result.Target, doc.Request.Source.Generation, result.Scope, *result.Candidate, time.Now().UTC()); err == nil {
		return result, registry.ErrConflict
	} else if !errors.Is(err, registry.ErrConflict) && !errors.Is(err, registry.ErrMissing) {
		return result, err
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	path, err := store.PrepareContinuity(doc.Request, *doc.Proof, time.Now().UTC())
	if err == nil && path != result.Target {
		err = registry.ErrConflict
	}
	return result, errors.Join(err, ctx.Err())
}

// CheckIssuerContinuity reads and revalidates the archived dossier for the
// exact proposal and pair. Proof may be omitted. Failure can mean absent,
// stale or inconsistent evidence; it is never permission to repeat a PKI
// effect. This operation neither repairs evidence nor changes publication.
// A successful check is an observation, not an activation permit.
func CheckIssuerContinuity(ctx context.Context, store *registry.Store, filename string, maxBytes int) (IssuerContinuityInspection, error) {
	doc, result, err := readIssuerContinuity(ctx, store, filename, maxBytes)
	if err != nil {
		return result, err
	}
	if result.Candidate == nil {
		return result, ErrIssuerServiceFile
	}
	err = store.RecheckContinuity(result.Target, doc.Request.Source.Generation, result.Scope, *result.Candidate, time.Now().UTC())
	return result, errors.Join(err, ctx.Err())
}

func readIssuerContinuity(ctx context.Context, store *registry.Store, filename string, maxBytes int) (IssuerContinuityFile, IssuerContinuityInspection, error) {
	var doc IssuerContinuityFile
	var result IssuerContinuityInspection
	if ctx == nil || store == nil || maxBytes <= 0 || maxBytes >= math.MaxInt {
		return doc, result, registry.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return doc, result, err
	}
	raw, err := readIssuerFile(filename, maxBytes)
	if err != nil {
		return doc, result, err
	}
	defer clear(raw)
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if checkIssuerJSON(raw) != nil || decoder.Decode(&doc) != nil || doc.Proposal == nil && doc.Proof != nil {
		return doc, result, ErrIssuerServiceFile
	}
	if err := ctx.Err(); err != nil {
		return doc, result, err
	}
	result.Document = sha256.Sum256(raw)
	result.Target, result.Scope, err = store.ContinuityTarget(doc.Request)
	if err != nil {
		return doc, result, err
	}
	if doc.Proposal != nil {
		if err := checkContinuityProposal(store, doc, result); err != nil {
			return doc, result, err
		}
		candidate, err := doc.Proposal.Digest()
		if err != nil {
			return doc, result, err
		}
		result.Candidate = &candidate
	}
	return doc, result, ctx.Err()
}

func checkContinuityProposal(store *registry.Store, doc IssuerContinuityFile, result IssuerContinuityInspection) error {
	p, r := doc.Proposal, doc.Request
	if p.Authority != r.Authority || p.Epoch != r.Epoch || p.Expected != r.Revision {
		return registry.ErrConflict
	}
	if err := store.CheckRevisionBase(*p); err != nil {
		return err
	}
	for _, spec := range p.Spec.Issuers {
		if spec.Path.Generation == r.Target {
			if spec.Path != result.Target || spec.CRLScope != result.Scope || spec.KeyRef != r.KeyRef || spec.ContinuityFrom != r.Source.Generation {
				return registry.ErrConflict
			}
			return nil
		}
	}
	return registry.ErrConflict
}
