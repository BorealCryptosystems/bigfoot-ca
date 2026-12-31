// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/issuers"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/racut"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/google/uuid"
)

// Only resolved public data is retained. The alias is re-resolved on each
// owner against the operator's local inventory before any key is opened.
type planIntent struct {
	Schema            uint8
	Input             authority.IssuerPlanRequest
	Provisioner       string
	Adapter           provisioner.Type
	From, To          uuid.UUID
	Anchor, Key, SPKI registry.Digest
}

func (p *planService) execute(ctx context.Context, access authority.IssuerPlanAccess, call authority.IssuerPlanCall) (authority.IssuerPlanView, error) {
	var empty authority.IssuerPlanView
	release, err := p.owner.borrow(ctx)
	if err != nil {
		return empty, err
	}
	defer release()
	if !p.lock.TryLock() {
		return empty, registry.ErrBusy
	}
	defer p.lock.Unlock()
	name := call.Lookup
	switch {
	case call.Create != nil:
		name = call.Create.Name
	case call.Import != nil:
		name = call.Import.Name
	case call.Apply != nil:
		name = call.Apply.Name
	}
	if !safePlanName(name) {
		return empty, registry.ErrInvalid
	}
	s := p.owner.store
	plan, err := s.LookupPlan(name)
	existing := err == nil
	if err == registry.ErrMissing && call.Create != nil {
		plan, err = p.create(ctx, access, *call.Create)
	}
	if err != nil {
		return empty, err
	}
	var intent planIntent
	if json.Unmarshal([]byte(plan.Request.Payload), &intent) != nil || intent.Schema != 1 || intent.Input.Name != name {
		return empty, registry.ErrStore
	}
	if call.Create != nil {
		if err = p.authorize(access, intent); err != nil {
			return empty, err
		}
	}
	if call.Create != nil && intent.Input != *call.Create {
		return empty, registry.ErrConflict
	}
	if existing && call.Create != nil && plan.Reference.Version == 0 {
		// Re-resolve the entire request, including the current base and the
		// local public identity. ReservePlan will reject any change. Never retry
		// a signer once its durable enrollment has been claimed.
		resume := intent.Input.KeyAlias == ""
		if !resume {
			_, _, e := s.EnrollmentCSR(plan.Reference.ID)
			if e != nil && e != registry.ErrMissing {
				return empty, e
			}
			resume = e == registry.ErrMissing
		}
		if resume {
			resumed, e := p.create(ctx, access, *call.Create)
			if e != nil {
				return empty, e
			}
			if resumed.Reference.ID != plan.Reference.ID || resumed.Request != plan.Request {
				return empty, registry.ErrConflict
			}
			plan = resumed
		}
	}
	if call.ID != uuid.Nil && plan.Reference.ID != call.ID {
		return empty, registry.ErrConflict
	}
	if call.Import != nil || call.Apply != nil {
		if err = p.authorize(access, intent); err != nil {
			return empty, err
		}
		if call.Import != nil {
			if intent.Input.KeyAlias == "" || intent.Input.SameDN != (call.Import.Continuity != nil) {
				return empty, registry.ErrConflict
			}
			// The caller may have lost the first response. Compare the entire
			// imported chain and parent evidence with the durable version before
			// touching publication state or any local signer.
			var dossier IssuerContinuityFile
			evidence, e := guidedEvidence(*call.Import, &dossier, intent.Key, access.Actor)
			if e != nil {
				return empty, e
			}
			current := plan.Reference.Version
			if current > 0 && (call.Import.Version == current || call.Import.Version == current-1) && evidence == plan.Evidence {
				for _, issuer := range plan.Proposal.Spec.Issuers {
					if issuer.Path.Generation != plan.Reference.ID {
						continue
					}
					chain, e := s.LoadPath(issuer.Path)
					if e != nil {
						return empty, e
					}
					if slices.EqualFunc(chain.DER, call.Import.Chain, bytes.Equal) {
						if intent.Input.SameDN {
							if dossier.Proof == nil || !bytes.Equal(call.Import.ParentCRL, dossier.Proof.ParentCRL) {
								return empty, registry.ErrConflict
							}
							if dossier.Proposal != nil {
								d, e := dossier.Proposal.Digest()
								if e != nil || d != dossier.Proof.Candidate || dossier.Proposal.Plan == nil || *dossier.Proposal.Plan != plan.Reference {
									return empty, registry.ErrConflict
								}
							}
							if s.MatchContinuity(issuer.Path, *dossier.Proof) != nil {
								return empty, registry.ErrConflict
							}
						}
						return p.view(plan, intent)
					}
					break
				}
			}
			if call.Import.Version != current || plan.Receipt.Number != 0 {
				return empty, registry.ErrConflict
			}
			var preview []byte
			plan, err = p.importChain(ctx, intent, plan, *call.Import, access.Actor, &preview)
			if err == nil && len(preview) > 0 {
				v, e := p.view(plan, intent)
				v.Rehearsal = preview
				return v, e
			}
		} else {
			if !intent.Input.SameDN && call.Apply.Transfer != nil || call.Apply.Version == 0 || plan.Reference.Version != call.Apply.Version || publicHex(plan.Fingerprint) != call.Apply.Fingerprint {
				return empty, registry.ErrConflict
			}
			if plan.Receipt.Number != 0 && call.Apply.Transfer != nil {
				var transfer registry.ContinuityTransfer
				if decodeGuidedEvidence(call.Apply.Transfer, &transfer) != nil || transfer.Target.Generation != plan.Reference.ID || transfer.Candidate != plan.Candidate || transfer.Actor != (registry.Digest{}) && transfer.Actor != access.Actor {
					return empty, registry.ErrConflict
				}
				transfer.Actor = access.Actor
				if e := s.MatchPlanTransfer(transfer); e != nil {
					return empty, e
				}
			}
			if plan.Receipt.Number == 0 {
				plan, err = p.apply(ctx, access, intent, plan, call.Apply.Transfer)
				if err == registry.ErrWaitingReplicas {
					v, e := p.view(plan, intent)
					if e == nil && v.State == "approved" {
						v.State = "waiting-replicas"
					}
					return v, e
				}
			}
		}
		if err != nil {
			return empty, err
		}
	}
	return p.view(plan, intent)
}

func (p *planService) authorize(a authority.IssuerPlanAccess, x planIntent) error {
	g := a.Grant
	if !g.PreparePlan || x.Input.Action == "retire" && !g.Retire ||
		(x.Input.SameDN || x.Input.Action == "restrict" || x.Input.Action == "revocation-only") && !g.Restrict {
		return authority.ErrIssuerPermission
	}
	if x.Provisioner != "" {
		prov, err := a.Resolve(x.Input.Provisioner)
		if err != nil || prov.GetID() != x.Provisioner || prov.GetType() != x.Adapter || g.TargetProvisioner != x.Provisioner {
			return authority.ErrIssuerPermission
		}
	}
	return nil
}

// Resolve the exact generation or an unambiguous legacy common name.
// Check both namespaces so a certificate name cannot shadow another generation.
func (p *planService) generation(q registry.Proposal, name string) (uuid.UUID, error) {
	if name == "" {
		return uuid.Nil, registry.ErrInvalid
	}
	var found uuid.UUID
	for _, entry := range q.Spec.Issuers {
		chain, err := p.owner.store.LoadPath(entry.Path)
		if err != nil {
			return uuid.Nil, err
		}
		if len(chain.DER) == 0 {
			return uuid.Nil, registry.ErrStore
		}
		cert, err := x509.ParseCertificate(chain.DER[len(chain.DER)-1])
		if err != nil {
			return uuid.Nil, registry.ErrStore
		}
		if cert.Subject.CommonName == name || entry.Path.Generation.String() == name {
			if found != uuid.Nil {
				return uuid.Nil, registry.ErrConflict
			}
			found = entry.Path.Generation
		}
	}
	if found == uuid.Nil {
		return uuid.Nil, registry.ErrMissing
	}
	return found, nil
}

func (p *planService) create(ctx context.Context, a authority.IssuerPlanAccess, in authority.IssuerPlanRequest) (registry.GuidedPlan, error) {
	var zero registry.GuidedPlan
	s := p.owner.store
	current, err := p.owner.service.Runtime().Current()
	if err != nil {
		return zero, err
	}
	base, err := s.LoadProposal(current.Revision.Candidate)
	if err != nil {
		return zero, err
	}
	x := planIntent{Schema: 1, Input: in}
	var selected provisioner.Interface
	if in.From != "" {
		x.From, err = p.generation(base, in.From)
		if err != nil {
			return zero, err
		}
	}
	if in.SameDN && (in.Action != "move" || in.KeyAlias == "") {
		return zero, registry.ErrInvalid
	}
	switch in.Action {
	case "restrict", "retire", "revocation-only":
		if x.From == uuid.Nil || in.To != "" || in.Provisioner != "" || in.Population != "" || in.KeyAlias != "" {
			return zero, registry.ErrInvalid
		}
	case "move", "add", "default":
		if (in.Action == "move") != (x.From != uuid.Nil) || (in.KeyAlias == "") == (in.To == "") || !safePlanName(in.Provisioner) {
			return zero, registry.ErrInvalid
		}
		prov, err := a.Resolve(in.Provisioner)
		if err != nil {
			return zero, registry.ErrMissing
		}
		selected = prov
		x.Provisioner, x.Adapter = prov.GetID(), prov.GetType()
		if in.To != "" {
			x.To, err = p.generation(base, in.To)
			if err != nil {
				return zero, err
			}
		}
	default:
		return zero, registry.ErrInvalid
	}
	if err = p.authorize(a, x); err != nil {
		return zero, err
	}
	if (in.Action == "restrict") != (in.Retain != "") || in.Action != "retire" && (in.Certificates != "" || in.Commitments != "" || in.Publication != "") {
		return zero, registry.ErrInvalid
	}
	if in.KeyAlias != "" {
		if !safePlanName(in.KeyAlias) || !safePlanName(in.Root) || in.Action == "default" || in.Subject == "" || strings.TrimSpace(in.Subject) != in.Subject || len(in.Subject) > registry.MaxProvisionerBytes || strings.IndexFunc(in.Subject, unicode.IsControl) >= 0 || in.DistributionPoint == "" || in.ParentMaxAge == 0 || in.ParentMaxAge > math.MaxInt64/uint64(time.Second) {
			return zero, registry.ErrInvalid
		}
		selection := authority.IssuerPlanChange{Action: in.Action, Provisioner: x.Provisioner, Adapter: x.Adapter, Population: in.Population, From: x.From}
		if err = selection.CheckNewIssuer(base.Spec); err != nil {
			return zero, err
		}
		if err = p.owner.service.checkLocations([]string{in.DistributionPoint}); err != nil {
			return zero, err
		}
		key, ok := p.keys[in.KeyAlias]
		root := p.roots[in.Root]
		if !ok || root.file == "" {
			return zero, registry.ErrMissing
		}
		at := time.Now().UTC()
		policies, err := storedIssuerPolicies(s, current.Revision.Candidate, at)
		if err != nil {
			return zero, err
		}
		selection.New = &registry.IssuerSpec{Profile: key.profile}
		if err = selection.CheckIssuance(base.Spec, policies, selected, at); err != nil {
			return zero, err
		}
		x.Anchor, x.SPKI = root.digest, sha256.Sum256(key.spki)
		if x.Key, err = issuerDigest(key.entry.KeyRef); err != nil {
			return zero, err
		}
		if _, err = p.checkLocal(x); err != nil {
			return zero, err
		}
		if in.SameDN {
			if _, err = p.priorSubject(base, x); err != nil {
				return zero, err
			}
		} else if _, err = p.generation(base, in.Subject); err != registry.ErrMissing {
			return zero, registry.ErrConflict
		}
	} else if in.Root != "" || in.Subject != "" || in.KeyType != "" || in.DistributionPoint != "" || in.ParentMaxAge != 0 {
		return zero, registry.ErrInvalid
	}
	raw, err := json.Marshal(x)
	if err != nil {
		return zero, registry.ErrInvalid
	}
	req := registry.PlanRequest{Alias: in.Name, Authority: base.Authority, Epoch: base.Epoch, Base: current.Revision, Intent: sha256.Sum256(raw), Payload: string(raw)}
	if in.KeyAlias == "" {
		q, rules, e := p.build(x, req, nil)
		if e != nil {
			return zero, e
		}
		if x.To != uuid.Nil {
			var p authority.IssuerPolicies
			if json.Unmarshal(rules, &p) != nil {
				return zero, registry.ErrStore
			}
			if e = checkPlanTarget(a, x, q, p); e != nil {
				return zero, e
			}
		}
		plan, e := s.ReservePlan(ctx, req, a.Actor)
		if e != nil {
			return zero, e
		}
		return s.FinalizePlanDocument(ctx, plan.Reference, q, req.Intent, rules)
	}
	racut.Mark("plan-reserving")
	plan, err := s.ReservePlan(ctx, req, a.Actor)
	if err != nil {
		return zero, err
	}
	racut.Mark("plan-reserved")
	if plan.Reference.Version != 0 {
		return plan, nil
	}
	return plan, p.enroll(ctx, x, plan)
}

func (p *planService) checkLocal(x planIntent) (localSigner, error) {
	k, ok := p.keys[x.Input.KeyAlias]
	root := p.roots[x.Input.Root]
	if !ok || root.file == "" || k.entry.KeyRef != publicHex(x.Key) || sha256.Sum256(k.spki) != x.SPKI {
		return localSigner{}, registry.ErrConflict
	}
	_, d, err := localAnchorDigest(root.file)
	if err != nil || d != root.digest || d != x.Anchor {
		return localSigner{}, registry.ErrConflict
	}
	typ := k.profile.Name
	if typ == "ECDSA" {
		typ = k.profile.Curve
	} else if typ == "RSA" {
		typ = fmt.Sprintf("RSA-%d", k.profile.Bits)
	}
	if x.Input.KeyType != "" && x.Input.KeyType != typ {
		return localSigner{}, registry.ErrConflict
	}
	return k, nil
}

func (p *planService) enroll(ctx context.Context, x planIntent, plan registry.GuidedPlan) (err error) {
	k, err := p.checkLocal(x)
	if err != nil {
		return err
	}
	resources := &LocalIssuerService{pool: p.owner.providerPool()}
	defer func() { err = errors.Join(err, resources.Close()) }()
	reader, err := newIssuerSourceReader(resources, p.owner.document.TokenManagers)
	if err != nil {
		return err
	}
	defer reader.clearSecrets()
	source, err := reader.source(ctx, k.entry, k.profile, k.spki, 0)
	if err != nil {
		return err
	}
	if source.Reference() != x.Key {
		return registry.ErrConflict
	}
	subject, err := asn1.Marshal(pkix.Name{CommonName: x.Input.Subject}.ToRDNSequence())
	if err != nil {
		return registry.ErrInvalid
	}
	if x.Input.SameDN {
		base, e := p.owner.store.LoadProposal(plan.Request.Base.Candidate)
		if e != nil {
			return e
		}
		subject, err = p.priorSubject(base, x)
		if err != nil {
			return err
		}
	}
	id := plan.Reference.ID
	e := registry.Enrollment{ID: id, Generation: id, SubjectDER: subject, SPKI: k.spki, KeyRef: x.Key}
	if x.Input.SameDN {
		e.ContinuityFrom = x.From
	}
	_, err = issuers.PrepareLiveCSR(ctx, p.owner.store, e, source)
	if err == nil {
		racut.Mark("csr-stored")
	}
	return err
}

func (p *planService) build(x planIntent, req registry.PlanRequest, next *registry.IssuerSpec) (registry.Proposal, []byte, error) {
	var zero registry.Proposal
	s := p.owner.store
	base, err := s.LoadProposal(req.Base.Candidate)
	if err != nil {
		return zero, nil, err
	}
	at := time.Now().UTC()
	rules, err := storedIssuerPolicies(s, req.Base.Candidate, at)
	if err != nil {
		return zero, nil, err
	}
	in := x.Input
	change := authority.IssuerPlanChange{Action: in.Action, Provisioner: x.Provisioner, Adapter: x.Adapter, Population: in.Population, From: x.From, To: x.To, New: next}
	if next != nil {
		change.To = next.Path.Generation
	}
	if in.Action == "restrict" {
		r := decision.Rights{Issue: decision.Deny, Renew: decision.Deny, Rekey: decision.Deny}
		if in.Retain != "none" {
			for _, op := range strings.Split(in.Retain, ",") {
				switch op {
				case "issue":
					r.Issue = decision.Allow
				case "renew":
					r.Renew = decision.Allow
				case "rekey":
					r.Rekey = decision.Allow
				default:
					return zero, nil, registry.ErrInvalid
				}
			}
		}
		change.Retain = r
	}
	if in.Action == "retire" {
		if !issuerAdminDigest(in.Certificates) || !issuerAdminDigest(in.Commitments) || !issuerAdminDigest(in.Publication) {
			return zero, nil, registry.ErrInvalid
		}
		change.Closure.Generation = x.From
		change.Closure.Certificates, _ = issuerDigest(in.Certificates)
		change.Closure.Commitments, _ = issuerDigest(in.Commitments)
		change.Closure.Publication, _ = issuerDigest(in.Publication)
	}
	q, rules, err := change.Build(base, rules, at)
	if err != nil {
		return zero, nil, err
	}
	raw, err := json.Marshal(rules)
	return q, raw, err
}

func (p *planService) importChain(ctx context.Context, x planIntent, plan registry.GuidedPlan, in authority.IssuerPlanImport, actor registry.Digest, preview *[]byte) (registry.GuidedPlan, error) {
	var zero registry.GuidedPlan
	key, err := p.checkLocal(x)
	if err != nil {
		return zero, err
	}
	s := p.owner.store
	current, err := s.CurrentRevision()
	if err != nil || current != plan.Request.Base {
		return zero, registry.ErrConflict
	}
	if len(in.Chain) < 2 || composite.CheckTransportChain(in.Chain) != nil || sha256.Sum256(in.Chain[0]) != x.Anchor || len(in.ParentCRL) == 0 || len(in.ParentCRL) > composite.MaxCompositeCRLDERBytes {
		return zero, registry.ErrInvalid
	}
	leaf, err := x509.ParseCertificate(in.Chain[len(in.Chain)-1])
	if err != nil {
		return zero, registry.ErrInvalid
	}
	e, _, err := s.EnrollmentCSR(plan.Reference.ID)
	if err != nil {
		return zero, err
	}
	if e.Generation != plan.Reference.ID || e.KeyRef != x.Key || !bytes.Equal(e.SPKI, key.spki) || !bytes.Equal(e.SPKI, leaf.RawSubjectPublicKeyInfo) || !bytes.Equal(e.SubjectDER, leaf.RawSubject) {
		return zero, registry.ErrConflict
	}
	if x.Input.SameDN {
		return p.importContinuity(ctx, x, plan, in, key, actor, preview)
	}
	at := time.Now().UTC()
	racut.Mark("path-registering")
	path, err := s.RegisterPath(e.Generation, x.Key, x.Anchor, in.Chain[1:], at)
	if err != nil {
		return zero, err
	}
	racut.Mark("path-registered")
	if err = s.RecordParent(path, in.ParentCRL, at, x.Input.ParentMaxAge); err != nil {
		return zero, err
	}
	racut.Mark("parent-recorded")
	status, _, err := s.ParentStatus(path)
	if err != nil || status.Revoked || !status.Fresh(at) || status.Fingerprint != sha256.Sum256(in.ParentCRL) {
		return zero, registry.ErrConflict
	}
	ref, err := s.PlanScope(registry.CRLScope{Owner: path, IDP: x.Input.DistributionPoint})
	if err != nil {
		return zero, err
	}
	racut.Mark("scope-recorded")
	next := registry.IssuerSpec{Path: path, Profile: key.profile, KeyRef: x.Key, State: decision.Active, CRLScope: ref, MaxAgeSeconds: x.Input.ParentMaxAge}
	q, rules, err := p.build(x, plan.Request, &next)
	if err != nil {
		return zero, err
	}
	final, err := s.FinalizePlanDocument(ctx, plan.Reference, q, status.Fingerprint, rules)
	if err == nil {
		racut.Mark("import-stored")
	}
	return final, err
}

func (p *planService) view(plan registry.GuidedPlan, x planIntent) (authority.IssuerPlanView, error) {
	var empty authority.IssuerPlanView
	req := plan.Request
	v := authority.IssuerPlanView{Name: req.Alias, ID: plan.Reference.ID, Version: plan.Reference.Version, Authority: req.Authority, Epoch: req.Epoch, Base: req.Base.Number, Previous: publicHex(req.Base.Candidate), State: "reserved", Intent: x.Input}
	s := p.owner.store
	if x.Input.KeyAlias != "" {
		v.Anchor, v.PublicKey = publicHex(x.Anchor), publicHex(x.SPKI)
		e, csr, err := s.EnrollmentCSR(plan.Reference.ID)
		if err == registry.ErrMissing && v.Version == 0 {
			return v, nil
		}
		if err != nil {
			return empty, err
		}
		if e.KeyRef != x.Key || e.Generation != plan.Reference.ID || sha256.Sum256(e.SPKI) != x.SPKI {
			return empty, registry.ErrStore
		}
		v.CSR = csr
		v.State = "awaiting-import"
	}
	if v.Version == 0 {
		return v, nil
	}
	v.Fingerprint = publicHex(plan.Fingerprint)
	v.State = "review"
	base, err := s.LoadProposal(req.Base.Candidate)
	if err != nil {
		return empty, err
	}
	raw, err := s.LoadPolicyDocument(req.Base.Candidate)
	if err != nil {
		return empty, err
	}
	var policies authority.IssuerPolicies
	if json.Unmarshal(raw, &policies) != nil {
		return empty, registry.ErrStore
	}
	before, err := p.owner.administration.ProjectPlan(base, policies)
	if err != nil {
		return empty, err
	}
	before.Candidate = v.Previous
	v.Before = &before
	v.Evidence = publicHex(plan.Evidence)
	v.Required = plan.Proposal.Replicas
	if id := p.owner.document.ReplicaID; id != uuid.Nil {
		v.LocalReplica = id.String()
	}
	head, err := s.CurrentRevision()
	if err != nil {
		return empty, err
	}
	live, err := s.LoadProposal(head.Candidate)
	if err != nil {
		return empty, err
	}
	v.Obligations, err = s.PlanObligations(live.Spec, time.Now().UTC())
	if err != nil {
		return empty, err
	}
	raw, err = s.PlanPolicy(plan)
	if err != nil {
		return empty, err
	}
	policies = authority.IssuerPolicies{}
	if json.Unmarshal(raw, &policies) != nil {
		return empty, registry.ErrStore
	}
	after, err := p.owner.administration.ProjectPlan(plan.Proposal, policies)
	if err != nil {
		return empty, err
	}
	v.After = &after
	if plan.Candidate != (registry.Digest{}) {
		v.Decision = publicHex(plan.Proposal.Approval)
		v.Candidate = publicHex(plan.Candidate)
		v.State = "approved"
	}
	if plan.Receipt.Number != 0 {
		v.State = "committed"
		v.Revision = plan.Receipt.Number
		status, err := p.owner.service.Runtime().Current()
		v.Adopted = err == nil && status.Revision == plan.Receipt
	} else if head, err := s.CurrentRevision(); err != nil {
		return empty, err
	} else if head != req.Base {
		v.State = "stale"
	} else if x.Input.SameDN && v.State == "approved" {
		for _, issuer := range plan.Proposal.Spec.Issuers {
			if issuer.Path.Generation != plan.Reference.ID {
				continue
			}
			der, auth, e := s.ContinuityDraft(plan.Candidate, issuer.Path)
			if e == nil && len(der) > 0 {
				v.DraftCRL, v.Authorization = der, publicHex(auth)
			}
		}
	}
	return v, nil
}
