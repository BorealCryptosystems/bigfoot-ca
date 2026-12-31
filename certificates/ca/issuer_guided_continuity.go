// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"slices"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
)

func decodeGuidedEvidence(raw []byte, value any) error {
	if len(raw) == 0 || len(raw) > authority.IssuerPlanImportLimit || checkIssuerJSON(raw) != nil {
		return registry.ErrInvalid
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(value) != nil {
		return registry.ErrInvalid
	}
	return nil
}

func (p *planService) priorSubject(base registry.Proposal, x planIntent) ([]byte, error) {
	for _, v := range base.Spec.Issuers {
		if v.Path.Generation != x.From {
			continue
		}
		if v.KeyRef == x.Key || v.State != decision.Active && v.State != decision.Restricted {
			return nil, registry.ErrConflict
		}
		chain, err := p.owner.store.LoadPath(v.Path)
		if err != nil || len(chain.DER) == 0 {
			return nil, registry.ErrStore
		}
		cert, err := x509.ParseCertificate(chain.DER[len(chain.DER)-1])
		if err != nil || cert.Subject.CommonName != x.Input.Subject || sha256.Sum256(cert.RawSubjectPublicKeyInfo) == x.SPKI {
			return nil, registry.ErrConflict
		}
		return cert.RawSubject, nil
	}
	return nil, registry.ErrMissing
}

// Bind the required clients, mode and limits, not the candidate-dependent
// readings. Those are sealed separately in the immutable candidate receipt.
func guidedEvidence(in authority.IssuerPlanImport, doc *IssuerContinuityFile, key, actor registry.Digest) (registry.Digest, error) {
	parent := sha256.Sum256(in.ParentCRL)
	if in.Continuity == nil {
		return parent, nil
	}
	if err := decodeGuidedEvidence(in.Continuity, doc); err != nil {
		return registry.Digest{}, err
	}
	if doc.Request.KeyRef == (registry.Digest{}) {
		doc.Request.KeyRef = key
	}
	if doc.Proof != nil && doc.Proof.Operator == (registry.Digest{}) {
		doc.Proof.Operator = actor
	}
	raw, err := json.Marshal(doc.Request)
	if err != nil {
		return registry.Digest{}, err
	}
	request := sha256.Sum256(raw)
	return sha256.Sum256(append(parent[:], request[:]...)), nil
}

func (p *planService) importContinuity(ctx context.Context, x planIntent, plan registry.GuidedPlan, in authority.IssuerPlanImport, key localSigner, actor registry.Digest, preview *[]byte) (registry.GuidedPlan, error) {
	var zero registry.GuidedPlan
	var doc IssuerContinuityFile
	evidence, err := guidedEvidence(in, &doc, x.Key, actor)
	if err != nil {
		return zero, err
	}
	r := doc.Request
	if r.Authority != plan.Request.Authority || r.Epoch != plan.Request.Epoch || r.Revision != plan.Request.Base.Number || r.Source.Generation != x.From || r.Target != plan.Reference.ID || r.KeyRef != x.Key || r.Anchor != x.Anchor || r.MaxAgeSeconds != x.Input.ParentMaxAge || r.IDP != x.Input.DistributionPoint || !slices.EqualFunc(r.Intermediates, in.Chain[1:], bytes.Equal) {
		return zero, registry.ErrConflict
	}
	s := p.owner.store
	target, scope, err := s.ContinuityTarget(r)
	if err != nil {
		return zero, err
	}
	urls := append([]string{r.IDP}, r.Aliases...)
	if err = p.owner.service.checkLocations(urls); err != nil {
		return zero, err
	}
	next := registry.IssuerSpec{Path: target, Profile: key.profile, KeyRef: x.Key, State: decision.Active, CRLScope: scope, MaxAgeSeconds: r.MaxAgeSeconds, ContinuityFrom: x.From}
	q, rules, err := p.build(x, plan.Request, &next)
	if err != nil {
		return zero, err
	}
	proof, err := s.PreviewContinuity(plan, q, evidence, actor, r)
	if err != nil {
		return zero, err
	}
	if doc.Proposal == nil && doc.Proof == nil {
		proof.ParentCRL = in.ParentCRL
		// Return only the public rehearsal inputs. The service supplies its
		// internal key handle, proposal and attribution on the complete import.
		doc.Request.KeyRef = registry.Digest{}
		proof.Operator = registry.Digest{}
		doc.Proof = &proof
		*preview, err = json.Marshal(doc)
		return plan, err
	}
	if doc.Proof == nil || doc.Proof.Candidate != proof.Candidate || doc.Proof.Operator != actor || !bytes.Equal(doc.Proof.ParentCRL, in.ParentCRL) {
		return zero, registry.ErrConflict
	}
	id := proof.Candidate
	if doc.Proposal != nil {
		if d, e := doc.Proposal.Digest(); e != nil || d != id {
			return zero, registry.ErrConflict
		}
	}
	if err = ctx.Err(); err != nil {
		return zero, err
	}
	at := time.Now().UTC()
	if err = s.MatchContinuity(target, *doc.Proof); err == registry.ErrMissing {
		path, e := s.PrepareContinuity(r, *doc.Proof, at)
		if e != nil {
			return zero, e
		}
		if path != target {
			return zero, registry.ErrConflict
		}
	} else if err != nil {
		return zero, err
	}
	if err = s.RecheckContinuity(target, x.From, scope, id, at); err != nil {
		return zero, err
	}
	return s.FinalizePlanDocument(ctx, plan.Reference, q, evidence, rules)
}
