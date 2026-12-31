// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"math"
	"slices"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/google/uuid"
)

// ContinuityMode is selected for one named predecessor and successor.
// The zero value does not allow distinguished-name reuse.
type ContinuityMode string

const (
	// ContinuousList keeps the historical population, routes and counter.
	ContinuousList ContinuityMode = "continuous"
	// PartitionedLists requires distinct, verified leaf DPs and signed IDPs.
	PartitionedLists ContinuityMode = "partitioned"
)

// ContinuityRequest describes an offline candidate, never an active owner.
// Revision is the expected active revision. Anchor must be independently
// pinned. Intermediates are in parent-to-child order, including the target
// unless it is the anchor. MaxUses bounds the complete historical review.
// MaxAgeSeconds is the direct parent's evidence policy. Clients are the
// operator's required, distinct client configuration digests (1..16).
type ContinuityRequest struct {
	Authority     uuid.UUID
	Epoch         uint64
	Revision      uint64
	Source        Path
	SourceScope   Digest
	Target        uuid.UUID
	KeyRef        Digest
	Anchor        Digest
	Intermediates [][]byte
	MaxAgeSeconds uint64
	MaxUses       uint16
	Mode          ContinuityMode
	IDP           string
	Aliases       []string
	Clients       []Digest
}

// ContinuityReading identifies one externally authenticated client report.
// Accepted and Rejected identify the exact DER tested at URL for Leaf.
// The caller establishes provenance and authorization before submission.
// These fields do not replace the local certificate and CRL checks.
type ContinuityReading struct {
	Candidate Digest
	Client    Digest
	URL       string
	Leaf      Digest
	Accepted  Digest
	Rejected  Digest
	Report    Digest
}

// ContinuityProof carries public, independently collected rehearsal evidence.
// The rehearsal leaf and list belong to an isolated, non-serving candidate.
// Writers identifies the sole designated successor producer. Exclusion is
// the authenticated evidence of exclusive ownership for that rehearsal.
// The real producer must be fenced again before any live transfer.
type ContinuityProof struct {
	Candidate      Digest
	Operator       Digest
	SourceChange   uint64
	SourceUses     uint64
	PreviousWriter uuid.UUID
	Writers        []uuid.UUID
	Exclusion      Digest
	ParentCRL      []byte
	TrialLeaf      []byte
	TrialCRL       []byte
	Readings       []ContinuityReading
}

// ContinuityTarget computes the references for the candidate fingerprint.
// It does not reserve a name, archive a path, authorize or activate anything.
func (s *Store) ContinuityTarget(req ContinuityRequest) (Path, Digest, error) {
	if s.importing || req.Authority != s.config.Site.Authority || req.Epoch != s.config.Epoch ||
		!validCounter(req.Revision) || !validCounter(req.Revision+1) || !validID(req.Source.Generation) ||
		!present(req.SourceScope) || !validID(req.Target) || req.Target == req.Source.Generation ||
		!present(req.KeyRef) || !present(req.Anchor) || req.MaxUses == 0 ||
		req.MaxAgeSeconds > math.MaxInt64/uint64(time.Second) || len(req.Intermediates) > composite.MaxTransportCertificates-2 ||
		len(req.Clients) == 0 || len(req.Clients) > 16 {
		return Path{}, Digest{}, ErrInvalid
	}
	for i, client := range req.Clients {
		if !present(client) || slices.Contains(req.Clients[:i], client) {
			return Path{}, Digest{}, ErrInvalid
		}
	}
	active, err := s.CurrentRevision()
	if err != nil {
		return Path{}, Digest{}, err
	}
	if active.Number != req.Revision {
		return Path{}, Digest{}, ErrConflict
	}
	refs := []Digest{req.Anchor}
	total := 0
	for _, raw := range req.Intermediates {
		if len(raw) == 0 || len(raw) > maxDER || len(raw) > composite.MaxTransportChainDERBytes-total {
			return Path{}, Digest{}, ErrInvalid
		}
		total += len(raw)
		refs = append(refs, sha256.Sum256(raw))
	}
	target := Path{Generation: req.Target, Version: refs[len(refs)-1], Chain: chainDigest(refs)}
	next := CRLScope{Owner: target, IDP: req.IDP, Aliases: req.Aliases}
	scope, err := next.reference(s.config)
	if err != nil {
		return Path{}, Digest{}, err
	}
	h, err := s.CRLStatus(req.SourceScope)
	if err != nil {
		return Path{}, Digest{}, err
	}
	if h.Policy.Owner != req.Source {
		return Path{}, Digest{}, ErrConflict
	}
	switch req.Mode {
	case ContinuousList:
		if h.Policy.IDP != next.IDP || !slices.Equal(h.Policy.Aliases, next.Aliases) {
			return Path{}, Digest{}, ErrConflict
		}
		return target, req.SourceScope, nil
	case PartitionedLists:
		for _, u := range next.urls() {
			if slices.Contains(h.Policy.urls(), u) {
				return Path{}, Digest{}, ErrConflict
			}
		}
		return target, scope, nil
	default:
		return Path{}, Digest{}, ErrInvalid
	}
}

// A receipt identifies the evidence admitted offline. The caller retains
// the authenticated external reports. No private signer data is archived.
type continuityReceipt struct {
	Request      Digest `json:",omitzero"`
	Authority    uuid.UUID
	Epoch        uint64
	Revision     uint64
	Candidate    Digest
	Source       Path
	Target       Path
	KeyRef       Digest
	Name         Digest
	SourceScope  Digest
	SourceChange uint64
	Scope        Digest
	Policy       CRLScope
	Mode         ContinuityMode
	Uses         uint64
	Issuances    uint64
	Inventory    Digest
	TrialSerial  string
	TrialLeaf    Digest
	Sample       Digest
	Clients      []Digest
	TrialList    Digest
	Parent       Digest
	SourceParent Digest
	Evidence     Digest
	Checked      time.Time
	Until        time.Time
}

type continuityPlan struct {
	receipt   continuityReceipt
	parent    ParentEvidence
	parentDER []byte
}

func (s *Store) continuityChain(req ContinuityRequest, at time.Time) (Chain, error) {
	var anchor []byte
	err := s.run(false, func(tx transaction) error {
		var err error
		anchor, err = fetchDER(tx, s.config.index("anchor", req.Anchor[:]), req.Anchor)
		return err
	})
	if err != nil {
		return Chain{}, err
	}
	chain := Chain{DER: append([][]byte{anchor}, req.Intermediates...), KeyRef: req.KeyRef}
	if composite.CheckTransportChain(chain.DER) != nil {
		return Chain{}, ErrInvalid
	}
	if _, err = composite.VerifyMixedIssuerChain(anchor, req.Intermediates, pathOptions(at)); err != nil {
		return Chain{}, ErrInvalid
	}
	return chain, nil
}

func earlier(a, b time.Time) time.Time {
	if a.IsZero() || b.Before(a) {
		return b
	}
	return a
}

func (p *continuityPlan) parentStatus(chain Chain, raw []byte, maxAge uint64) error {
	if len(chain.DER) == 1 {
		if len(raw) != 0 || maxAge != 0 {
			return ErrInvalid
		}
		return nil
	}
	at := p.receipt.Checked
	parent, serial, err := parentIdentity(chain)
	if err != nil {
		return err
	}
	status, err := composite.IssuerParentStatus(chain.DER[0], chain.DER[1:], raw, pathOptions(at))
	if err != nil || status != composite.RevocationGood {
		return ErrConflict
	}
	list, err := x509.ParseRevocationList(raw)
	if err != nil || !bytes.Equal(list.Raw, raw) || list.Number == nil || list.Number.Sign() < 0 || list.Number.BitLen() > 159 {
		return ErrInvalid
	}
	p.parent = ParentEvidence{
		Version: p.receipt.Target.Version, ParentKey: parent, Serial: serial,
		Number: list.Number.String(), Fingerprint: sha256.Sum256(raw), Size: len(raw),
		ThisUpdate: list.ThisUpdate.UTC(), NextUpdate: list.NextUpdate.UTC(), Checked: at, MaxAgeSeconds: maxAge,
	}
	if !p.parent.Fresh(at) {
		return ErrConflict
	}
	p.parentDER = bytes.Clone(raw)
	p.receipt.Parent = p.parent.Fingerprint
	return nil
}

// PrepareContinuity verifies a complete offline dossier, then reserves
// only the candidate identity and exact path. The source remains the sole
// owner of its name, historical issuances, routes and publication counter.
// Changed evidence requires another preparation before activation.
// at is the start of the operation, never a caller-selected validation time.
func (s *Store) PrepareContinuity(req ContinuityRequest, proof ContinuityProof, at time.Time) (Path, error) {
	target, scope, err := s.ContinuityTarget(req)
	if err != nil {
		return Path{}, err
	}
	at, err = s.referenceTime(at)
	if err != nil {
		return Path{}, err
	}
	if !present(proof.Candidate) || !present(proof.Operator) ||
		!validID(proof.PreviousWriter) || len(proof.Writers) != 1 || !validID(proof.Writers[0]) || !present(proof.Exclusion) ||
		len(proof.TrialLeaf) == 0 || len(proof.TrialLeaf) > maxDER ||
		len(proof.TrialCRL) == 0 || len(proof.TrialCRL) > composite.MaxCompositeCRLDERBytes ||
		len(proof.ParentCRL) > composite.MaxCompositeCRLDERBytes || len(proof.Readings) > 16*32 {
		return Path{}, ErrInvalid
	}
	chain, err := s.continuityChain(req, at)
	if err != nil {
		return Path{}, err
	}
	request, err := json.Marshal(req)
	if err != nil {
		return Path{}, ErrInvalid
	}
	p := continuityPlan{receipt: continuityReceipt{
		Request:   sha256.Sum256(request),
		Authority: req.Authority, Epoch: req.Epoch, Revision: req.Revision, Candidate: proof.Candidate,
		Source: req.Source, Target: target, KeyRef: req.KeyRef, SourceScope: req.SourceScope,
		SourceChange: proof.SourceChange, Scope: scope, Mode: req.Mode, Checked: at.UTC(),
		Policy:    CRLScope{Owner: target, IDP: req.IDP, Aliases: slices.Clone(req.Aliases)},
		TrialLeaf: sha256.Sum256(proof.TrialLeaf), TrialList: sha256.Sum256(proof.TrialCRL),
		Clients: slices.Clone(req.Clients),
	}}
	if err = p.parentStatus(chain, proof.ParentCRL, req.MaxAgeSeconds); err != nil {
		return Path{}, err
	}
	if err = s.continuityEvidence(&p, req, proof, chain); err != nil {
		return Path{}, err
	}
	// Hash only bounded public evidence references. The certificates and
	// lists themselves are already identified by exact DER digests.
	proof.ParentCRL = nil
	proof.TrialLeaf = nil
	proof.TrialCRL = nil
	raw, err := json.Marshal(proof)
	if err != nil || len(raw) > maxRecord {
		return Path{}, ErrInvalid
	}
	p.receipt.Evidence = sha256.Sum256(raw)
	return s.registerPath(req.Target, req.KeyRef, req.Anchor, req.Intermediates, at, &p)
}

// A generation whose name is reserved to another generation is staged.
// Neither a second certificate nor absent staging metadata grants rights.
func (s *Store) checkDNAuthority(tx transaction, id uuid.UUID) error {
	g, err := read[generation](tx, s.config.index("generation", id[:]))
	if err != nil || len(g.Name) == 0 {
		return ErrStore
	}
	name := sha256.Sum256(g.Name)
	owner, err := read[uuid.UUID](tx, s.config.index("name", name[:]))
	// An interrupted enrollment has no name owner by design. Report a
	// conflict only for the matching unresolved request. Missing ownership
	// for a completed request or unreadable evidence remains a store error.
	if err == ErrMissing {
		requestID, e := read[uuid.UUID](tx, s.config.index("awaiting-response", id[:]))
		if e == nil && validID(requestID) {
			pending, e := read[enrollmentRecord](tx, s.config.index("enrollment", requestID[:]))
			if e == nil && pending.Request.ID == requestID && pending.Request.Generation == id &&
				pending.Request.KeyRef == g.KeyRef && len(pending.CSR) == 0 {
				return ErrConflict
			}
		}
	}
	if err != nil || !validID(owner) {
		return ErrStore
	}
	if owner != id {
		member, err := s.membership(tx, id)
		if err == ErrMissing {
			return ErrConflict
		}
		if err != nil || member.Name != name {
			return ErrStore
		}
		mandate, err := read[ContinuityTransfer](tx, s.config.index("continuity-transfer", id[:]))
		if err != nil || mandate.Target.Generation != id || mandate.Candidate != member.Candidate ||
			publicHash(mandate) != member.Mandate {
			return ErrStore
		}
		first, err := read[generation](tx, s.config.index("generation", owner[:]))
		if err != nil || !bytes.Equal(first.Name, g.Name) {
			return ErrStore
		}
	}
	return nil
}

func (s *Store) claimContinuity(tx transaction, p continuityPlan, target Path, keyRef Digest, key identity.PublicKey, dn identity.DistinguishedName) error {
	v := p.receipt
	if target != v.Target || keyRef != v.KeyRef || dn.Digest() != v.Name {
		return ErrConflict
	}
	source, err := read[generation](tx, s.config.index("generation", v.Source.Generation[:]))
	if err != nil || !bytes.Equal(source.Name, dn.Canonical()) {
		return ErrConflict
	}
	now, err := s.referenceTime(v.Checked)
	if err != nil {
		return err
	}
	if p.parent.MaxAgeSeconds != 0 && !p.parent.Fresh(now) {
		return ErrConflict
	}
	if err := s.continuitySource(tx, v, now); err != nil {
		return err
	}
	idx := s.config.index
	id := target.Generation
	current, err := read[generation](tx, idx("generation", id[:]))
	switch err {
	case ErrMissing:
		if err = insert(tx, idx("generation", id[:]), generation{Key: key.Canonical(), Name: dn.Canonical(), KeyRef: keyRef}); err != nil {
			return err
		}
		if err = s.initObligations(tx, id); err != nil {
			return err
		}
		if err = immutableBytes(tx, idx("keyref", keyRef[:]), id[:]); err != nil {
			return err
		}
		for _, part := range guardParts(key) {
			hash := part.Digest()
			if err = insert(tx, idx("issuer-key", hash[:]), id); err != nil {
				return err
			}
		}
	case nil:
		if !bytes.Equal(current.Name, dn.Canonical()) || !bytes.Equal(current.Key, key.Canonical()) || current.KeyRef != keyRef {
			return ErrConflict
		}
	default:
		return err
	}
	if p.parent != (ParentEvidence{}) {
		k := idx("parent-status", target.Version[:])
		prev, err := read[ParentEvidence](tx, k)
		if err == nil {
			if err = p.parent.compatible(prev); err != nil {
				return err
			}
		} else if err != ErrMissing {
			return err
		}
		if err = s.saveList(tx, p.parentDER); err != nil {
			return err
		}
		if err = write(tx, k, p.parent); err != nil {
			return err
		}
	}
	return insert(tx, idx("continuity", id[:], v.Candidate[:]), v)
}
