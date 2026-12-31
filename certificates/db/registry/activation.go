// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"slices"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/google/uuid"
)

// SignerBinding is provided by the trusted catalog for a live, exclusively
// owned handle. Prove signs only a fresh, domain-separated readiness CSR.
// Its implementation must not re-enter the guard. The catalog pins every
// handle for the entire check or activation and owns its lifetime.
type SignerBinding struct {
	Path     Path
	KeyRef   Digest
	Provider Digest
	// PortableToken is set only by a catalog that checked a local v1 pin
	// and the shared, SPKI-bound v2 token reference. Provider remains the
	// actual local handle for serialization and proof of possession.
	PortableToken bool
	Prove         func(context.Context, Digest) ([]byte, error)
}

// Activation is the authenticated adapter's exact local change. Never
// decode this structure from the wire. Policy and Approval must match the
// approved proposal and the adapter must independently authorize the action.
// OtherRoles explicitly lists all managed non-CA public keys, including TLS,
// enrollment, JWK and co-signers. Empty inventories are explicit, never nil.
type Activation struct {
	// PolicyDocument pins the authority-level rights checked at activation.
	// Historical low-level callers may omit it only while no policy document
	// has ever been installed. It never authorizes the caller itself.
	PolicyDocument []byte
	Candidate      Digest
	Expected       Revision
	Epoch          uint64
	Authority      uuid.UUID
	Policy         Digest
	Approval       Digest
	Signers        []SignerBinding
	OtherRoles     []identity.PublicKey
	Continuity     []ContinuityTransfer
}

// ReadinessSubject builds the only permitted challenge subject: a single
// bounded CN. This ephemeral CSR must never be enrolled or published.
func ReadinessSubject(challenge Digest) ([]byte, error) {
	if !present(challenge) {
		return nil, ErrInvalid
	}
	name := pkix.Name{CommonName: "Bigfoot CA readiness " + base64.RawURLEncoding.EncodeToString(challenge[:])}
	return asn1.Marshal(name.ToRDNSequence())
}

type activationMode uint8

const (
	validatePlan activationMode = iota + 1
	activatePlan
	reopenPlan
	publisherPlan
	prepareReplicaPlan
)

type activationPlan struct {
	replica   *Replica
	g         *Guard
	s         *Store
	input     Activation
	proposal  Proposal
	mode      activationMode
	started   time.Time
	checked   map[uuid.UUID]checkedPath
	signers   map[uuid.UUID]SignerBinding
	peers     []stamp
	roles     []Digest
	transfers map[uuid.UUID]ContinuityTransfer
	scopes    map[Digest]CRLProof
}

// ValidateActivation checks an exact proposal and its current proofs without
// writing a pointer or issuing an activation capability. A shared guard also
// records this process's bounded confirmation. Activate repeats the checks.
func (g *Guard) ValidateActivation(ctx context.Context, s *Store, a Activation) error {
	if g != nil && g.shared {
		return g.ConfirmReplica(ctx, s, a, g.replicas[s])
	}
	_, err := g.activatePlan(ctx, s, a, validatePlan)
	return err
}

// Activate switches one local authority in a single transaction. Participants
// are checked and fenced, never switched by a distributed write. On an
// uncertain acknowledgement, observe CurrentRevision instead of retrying.
func (g *Guard) Activate(ctx context.Context, s *Store, a Activation) (Revision, error) {
	head, err := g.activatePlan(ctx, s, a, activatePlan)
	if err != nil && g != nil && g.shared && ctx != nil && ctx.Err() == nil && g.registered(s) {
		// A lost race or acknowledgement can already have one durable result.
		// Observe that exact result, never retry the mutation or its callbacks.
		if observed, observeErr := g.observeActivation(s, a); observeErr == nil {
			return observed, nil
		}
	}
	return head, err
}

// CheckCurrent verifies the already selected revision on a cold open. Both
// Expected and Candidate identify the current pointer. A prepared successor
// or a stale predecessor cannot be used for startup.
func (g *Guard) CheckCurrent(ctx context.Context, s *Store, a Activation) error {
	_, err := g.activatePlan(ctx, s, a, reopenPlan)
	return err
}

// CheckPublisher validates the already active authority, role inventory,
// policy reference and signer proofs for offline CRL repair only. A stale
// parent observation can restrict leaf issuance while still permitting a
// CRL. A positive revocation, foreign issuer or unavailable signer fails.
// The caller must call CheckCurrent again before opening general service.
func (g *Guard) CheckPublisher(ctx context.Context, s *Store, a Activation) error {
	_, err := g.activatePlan(ctx, s, a, publisherPlan)
	return err
}

func (g *Guard) activatePlan(ctx context.Context, s *Store, a Activation, mode activationMode) (Revision, error) {
	return g.executeActivation(ctx, s, a, mode, nil)
}

func (g *Guard) executeActivation(ctx context.Context, s *Store, a Activation, mode activationMode, replica *Replica) (Revision, error) {
	if ctx == nil || !g.registered(s) || s.importing || !present(a.Candidate) || a.Authority != s.AuthorityID() || a.Epoch != s.Epoch() ||
		a.Signers == nil || a.OtherRoles == nil || len(a.Signers) > MaxPlanIssuers || len(a.OtherRoles) > MaxPlanBindings || len(a.Continuity) > MaxPlanIssuers || len(a.PolicyDocument) > MaxRevisionBytes {
		return Revision{}, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return Revision{}, err
	}
	p := activationPlan{replica: replica, g: g, s: s, input: a, mode: mode, started: s.now().UTC(), signers: make(map[uuid.UUID]SignerBinding), transfers: make(map[uuid.UUID]ContinuityTransfer), scopes: make(map[Digest]CRLProof)}
	p.input.PolicyDocument = slices.Clone(a.PolicyDocument)
	p.input.OtherRoles = slices.Clone(a.OtherRoles)
	p.input.Signers = slices.Clone(a.Signers)
	if err := p.prepare(); err != nil {
		return Revision{}, err
	}
	if err := p.prove(ctx); err != nil {
		return Revision{}, err
	}
	return p.finish(ctx)
}

func exactDomains(domains, participants []uuid.UUID) bool {
	if len(participants) != len(domains) {
		return false
	}
	for _, domain := range domains {
		if !slices.Contains(participants, domain) {
			return false
		}
	}
	return true
}

func (p *activationPlan) prepare() error {
	a := p.input
	s := p.s
	current, err := s.CurrentRevision()
	if err != nil {
		return err
	}
	if current != a.Expected {
		return ErrConflict
	}
	q, err := s.LoadProposal(a.Candidate)
	if err != nil {
		return err
	}
	if q.Approval != a.Approval || q.Policy != a.Policy || !exactDomains(p.g.domains, q.Participants) {
		return ErrConflict
	}
	if p.mode == reopenPlan || p.mode == publisherPlan {
		if current.Candidate != a.Candidate || len(a.Continuity) != 0 {
			return ErrConflict
		}
	} else if q.Epoch != a.Epoch || q.Expected != current.Number || q.Previous != current.Candidate {
		return ErrConflict
	}
	p.proposal = q
	for _, peer := range p.g.stores {
		if !p.g.registered(peer) {
			return ErrConflict
		}
		head, err := peer.CurrentRevision()
		if err != nil {
			return err
		}
		if peer == s && head != current {
			return ErrConflict
		}
		p.peers = append(p.peers, stamp{Domain: peer.config.Site.Domain, Authority: peer.AuthorityID(), Epoch: peer.Epoch(), Revision: head})
	}
	inspection := q
	if p.mode == publisherPlan {
		inspection.Spec.Issuers = slices.Clone(q.Spec.Issuers)
		for i, v := range inspection.Spec.Issuers {
			if v.State != decision.Retired {
				inspection.Spec.Issuers[i].State = decision.RevocationOnly
			}
		}
	}
	p.checked, err = s.inspectPlan(inspection, p.started)
	if err != nil {
		return err
	}
	for _, b := range a.Signers {
		v := q.issuer(b.Path.Generation)
		if v.Path != b.Path || v.State == 0 || v.State == decision.Retired || v.KeyRef != b.KeyRef || !present(b.Provider) || b.Prove == nil || p.signers[v.Path.Generation].Prove != nil {
			return ErrConflict
		}
		p.signers[v.Path.Generation] = b
	}
	for _, v := range q.Spec.Issuers {
		if v.State != decision.Retired && p.signers[v.Path.Generation].Prove == nil {
			return ErrConflict
		}
	}
	if err := p.collectRoles(); err != nil {
		return err
	}
	return p.checkLists()
}

// Challenge every retained signer outside transactions and without a
// rank-one or material lock during its potentially slow provider call.
func (p *activationPlan) prove(ctx context.Context) error {
	for _, issuer := range p.proposal.Spec.Issuers {
		if issuer.State == decision.Retired {
			continue
		}
		id := issuer.Path.Generation
		b := p.signers[id]
		var nonce Digest
		if _, err := rand.Read(nonce[:]); err != nil {
			return ErrStore
		}
		domain := p.s.config.Site.Domain
		challenge := sha256.Sum256(encode([]byte("bigfoot/activation-proof/v1"), domain[:], p.input.Candidate[:], id[:], b.Path.Version[:], b.Path.Chain[:], b.Provider[:], nonce[:]))
		subject, err := ReadinessSubject(challenge)
		if err != nil {
			return err
		}
		checked := p.checked[id]
		key := checked.keys[len(checked.keys)-1]
		expected := Enrollment{SPKI: key.RawDER(), SubjectDER: subject}
		der, err := p.challenge(ctx, b, challenge)
		if err != nil {
			return err
		}
		if !expected.verifies(der) {
			return ErrConflict
		}
	}
	return ctx.Err()
}

func (p *activationPlan) challenge(ctx context.Context, b SignerBinding, challenge Digest) ([]byte, error) {
	claims := p.claims(false)
	claims.add(5, true, "handle", b.Provider[:])
	t, err := p.g.acquire(ctx, claims.ordered(), false)
	if err != nil {
		return nil, err
	}
	defer p.g.release(t)
	if err := p.g.inspectPeers(p.s, func(peer *Store, tx transaction, i int) error {
		return p.checkPeer(peer, tx, p.peers[i])
	}); err != nil {
		return nil, err
	}
	p.g.signing(t)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return b.Prove(ctx, challenge)
}
