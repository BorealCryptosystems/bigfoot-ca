// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/maintenancecli"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/racut"
)

// One private runtime document is the commit unit for a replica. The CA
// file remains the source of listener settings, authentication and grants.
// The digest detects mismatches, not malicious replacement by the owner.
type issuerCheckpoint struct {
	Schema    int
	Selection *issuerSelection
	Next      *issuerIntent
	Anchors   map[string]issuerRootPin
	Keys      map[string]issuerKeyPin
	Digest    registry.Digest
}
type issuerRootPin struct {
	Path   string
	Digest registry.Digest
}
type issuerKeyPin struct {
	Source IssuerSourceFile
	SPKI   []byte
}
type issuerIntent struct {
	Base                  registry.Revision
	Target                registry.Revision
	Plan                  registry.PlanReference
	Fingerprint, Approval registry.Digest
	Selection             issuerSelection
}
type issuerWitness struct {
	config                *config.Config
	mu                    sync.Mutex
	path                  string
	fileDigest            registry.Digest
	doc                   IssuerServiceFile
	lease                 *os.File
	allowMissingReference bool
}

func witnessDigest(doc IssuerServiceFile) (registry.Digest, error) {
	data := *doc.Checkpoint
	data.Digest = registry.Digest{}
	doc.Checkpoint = &data
	// The operator may change access grants without reapproving a selection.
	doc.Administration = nil
	raw, err := json.Marshal(doc)
	if err != nil {
		return registry.Digest{}, ErrIssuerServiceFile
	}
	return sha256.Sum256(raw), nil
}

func openIssuerWitness(path string, raw []byte, doc IssuerServiceFile, cfg *config.Config) (*issuerWitness, error) {
	if localEndpoint(doc.OperatorSocket) != nil || localEndpoint(path) != nil || doc.PendingRevision != nil {
		return nil, ErrIssuerServiceFile
	}
	copy := *cfg
	w := &issuerWitness{allowMissingReference: doc.Checkpoint == nil, config: &copy, path: path, fileDigest: sha256.Sum256(raw), doc: doc}
	if err := w.unchanged(); err != nil {
		return nil, err
	}
	if v := doc.Checkpoint; v != nil {
		d, err := witnessDigest(doc)
		if err != nil || v.Schema != 1 || v.Digest != d || len(v.Anchors) > registry.MaxPlanIssuers || len(v.Keys) > registry.MaxPlanIssuers || v.Anchors == nil || v.Keys == nil {
			return nil, ErrIssuerServiceFile
		}
		if n := v.Next; n != nil && (n.Base != doc.Revision || n.Target.Number != doc.Revision.Number+1 || n.Target.Candidate == (registry.Digest{}) || n.Plan.Version == 0) {
			return nil, ErrIssuerServiceFile
		}
	} else {
		w.doc.Checkpoint = &issuerCheckpoint{Schema: 1, Anchors: map[string]issuerRootPin{}, Keys: map[string]issuerKeyPin{}}
	}
	f, err := lockIssuerEndpoint(doc.OperatorSocket)
	if err != nil {
		return nil, err
	}
	w.lease = f
	if err = w.unchanged(); err != nil {
		f.Close()
		return nil, err
	}
	return w, nil
}

func (w *issuerWitness) unchanged() error {
	if localEndpoint(w.path) != nil {
		return ErrIssuerServiceFile
	}
	raw, err := maintenancecli.ReadOwnerOnlyFile(w.path, config.MaxConfigurationFileSize)
	if err != nil || sha256.Sum256(raw) != w.fileDigest {
		return ErrIssuerServiceFile
	}
	return nil
}

// A failed directory sync can follow a successful rename. The caller must
// keep traffic closed until the owner has verified and synced the new file.
func (w *issuerWitness) save(doc IssuerServiceFile) error {
	v := *doc.Checkpoint
	doc.Checkpoint = &v
	d, err := witnessDigest(doc)
	if err != nil {
		return err
	}
	v.Digest = d
	raw, err := json.Marshal(doc)
	if err != nil || len(raw) > config.MaxConfigurationFileSize || checkIssuerJSON(raw) != nil || w.unchanged() != nil {
		return ErrIssuerServiceFile
	}
	if err = w.replace(w.path, raw); err != nil {
		return err
	}
	w.doc = doc
	w.fileDigest = sha256.Sum256(raw)
	return w.sync()
}

func (w *issuerWitness) replace(path string, raw []byte) error {
	dir := filepath.Dir(w.path)
	f, err := os.CreateTemp(dir, ".issuer-*")
	if err != nil {
		return ErrIssuerServiceFile
	}
	name := f.Name()
	defer os.Remove(name)
	racut.Mark("replace-created")
	if _, err = f.Write(raw); err == nil {
		err = f.Sync()
	}
	if errors.Join(err, f.Close()) != nil {
		return ErrIssuerServiceFile
	}
	racut.Mark("replace-synced")
	if w.unchanged() != nil || os.Rename(name, path) != nil {
		return ErrIssuerServiceFile
	}
	racut.Mark("replace-renamed")
	return nil
}

func (w *issuerWitness) sync() error {
	f, err := os.Open(filepath.Dir(w.path))
	if err != nil {
		return ErrIssuerServiceFile
	}
	if errors.Join(f.Sync(), f.Close()) != nil || w.unchanged() != nil {
		return ErrIssuerServiceFile
	}
	return nil
}

func (w *issuerWitness) declare(name string, root *issuerRootPin, key *issuerKeyPin) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	doc := w.doc
	v := *doc.Checkpoint
	doc.Checkpoint = &v
	if root != nil {
		v.Anchors = maps.Clone(v.Anchors)
		v.Anchors[name] = *root
	} else {
		v.Keys = maps.Clone(v.Keys)
		v.Keys[name] = *key
	}
	return w.save(doc)
}

func (w *issuerWitness) stage(plan registry.GuidedPlan, selection issuerSelection) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	doc := w.doc
	ref, err := w.retainedReference()
	if err != nil || ref != confirmedIssuerReference(doc, doc.Revision) {
		return errIssuerFreshness
	}
	if doc.Revision != plan.Request.Base || doc.RegistryConfiguration.Site.Authority != plan.Request.Authority || doc.RegistryConfiguration.Epoch != plan.Request.Epoch {
		return registry.ErrConflict
	}
	v := *doc.Checkpoint
	v.Next = &issuerIntent{Base: doc.Revision, Target: registry.Revision{Number: doc.Revision.Number + 1, Candidate: plan.Candidate}, Plan: plan.Reference, Fingerprint: plan.Fingerprint, Approval: plan.Proposal.Approval, Selection: selection}
	doc.Checkpoint = &v
	return w.save(doc)
}

func (w *issuerWitness) advance(ctx context.Context, s *registry.Store, head registry.Revision, selection issuerSelection) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.checkAdvance(ctx, s, head, selection); err != nil {
		return err
	}
	return w.finish(ctx, s, head, selection)
}

// The cold path has exclusive ownership until it opens the operator socket.
// Check every independent pin before allowing even explicit CRL maintenance.
func (w *issuerWitness) checkAdvance(ctx context.Context, s *registry.Store, head registry.Revision, selection issuerSelection) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if current, err := s.CurrentRevision(); err != nil || current != head {
		return errors.Join(err, registry.ErrConflict)
	}
	doc := w.doc
	ref, err := w.retainedReference()
	if err != nil {
		return err
	}
	matched := ref == confirmedIssuerReference(doc, doc.Revision)
	if doc.Revision == head {
		if !matched {
			return errIssuerFreshness
		}
		return nil
	}
	if head.Number <= doc.Revision.Number {
		return registry.ErrConflict
	}
	prior := doc.Revision
	var last registry.GuidedPlan
	for prior.Number < head.Number {
		plan, err := s.CommittedSuccessor(ctx, prior)
		if err != nil {
			return err
		}
		n := doc.Checkpoint.Next
		if prior == doc.Revision {
			if n != nil && n.Target == plan.Receipt {
				if n.Plan != plan.Reference || n.Fingerprint != plan.Fingerprint || n.Approval != plan.Proposal.Approval {
					return registry.ErrConflict
				}
				encoded, e := encodeIssuerSelection(plan.Proposal.Spec)
				if e != nil || n.Selection.MaxPopulationPrincipals != encoded.MaxPopulationPrincipals || !bytes.Equal(n.Selection.Issuers, encoded.Issuers) || !bytes.Equal(n.Selection.Bindings, encoded.Bindings) {
					return registry.ErrConflict
				}
			} else if doc.RegistryDatabase == nil {
				return registry.ErrConflict
			}
		}
		prior = plan.Receipt
		matched = matched || ref == confirmedIssuerReference(doc, prior)
		last = plan
	}
	if !matched {
		return errIssuerFreshness
	}
	if prior != head {
		return registry.ErrConflict
	}
	expected, err := encodeIssuerSelection(last.Proposal.Spec)
	if err != nil || selection.MaxPopulationPrincipals != expected.MaxPopulationPrincipals || !bytes.Equal(selection.Issuers, expected.Issuers) || !bytes.Equal(selection.Bindings, expected.Bindings) {
		return registry.ErrConflict
	}
	return nil
}

func (w *issuerWitness) finish(ctx context.Context, s *registry.Store, head registry.Revision, selection issuerSelection) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if current, err := s.CurrentRevision(); err != nil || current != head {
		return errors.Join(err, registry.ErrConflict)
	}
	if err := w.publishReference(head); err != nil {
		return err
	}
	racut.Mark("reference-written")
	doc := w.doc
	if doc.Revision == head {
		return nil
	}
	v := *doc.Checkpoint
	v.Next = nil
	v.Selection = &selection
	doc.Revision, doc.Checkpoint = head, &v
	if err := w.save(doc); err != nil {
		return err
	}
	racut.Mark("checkpoint-written")
	return nil
}

// All local sources and trust decisions come from this replica. The SQL
// document can select a public key but cannot introduce a new key location.
func (v *issuerCheckpoint) inventory() (map[string]localAnchor, map[string]localSigner, error) {
	roots, keys := map[string]localAnchor{}, map[string]localSigner{}
	for name, r := range v.Anchors {
		if !safePlanName(name) || !issuerFilePath(r.Path) || r.Digest == (registry.Digest{}) {
			return nil, nil, ErrIssuerServiceFile
		}
		roots[name] = localAnchor{r.Path, r.Digest}
	}
	for name, k := range v.Keys {
		_, profile, err := decision.ParseSigningKey(k.SPKI)
		if err != nil || !safePlanName(name) || !issuerAdminDigest(k.Source.KeyRef) || !issuerAdminDigest(k.Source.LocalKeyRef) {
			return nil, nil, ErrIssuerServiceFile
		}
		keys[name] = localSigner{k.Source, slices.Clone(k.SPKI), profile}
	}
	return roots, keys, nil
}

// Reconstruct only the final catalog. Missing transitions are verified in
// order, without publication, approval, enrollment or activation.
func (s *LocalIssuerService) recoverSelection(ctx context.Context, cfg *config.Config, initial *config.IssuerPlan, head registry.Revision) (IssuerServiceFile, *config.IssuerPlan, issuerSelection, error) {
	doc := s.witness.doc
	v := doc.Checkpoint
	var empty issuerSelection
	if head.Number == doc.Revision.Number && head != doc.Revision {
		return doc, nil, empty, registry.ErrConflict
	}
	roots, keys, err := v.inventory()
	if err != nil {
		return doc, nil, empty, err
	}
	if head == doc.Revision && v.Selection == nil {
		return doc, initial, empty, nil
	}
	local := planService{owner: s, plan: initial, roots: roots, keys: keys}
	prior := doc.Revision
	for prior.Number < head.Number {
		plan, e := s.store.CommittedSuccessor(ctx, prior)
		if e != nil {
			return doc, nil, empty, e
		}
		if prior == doc.Revision && (v.Next == nil || v.Next.Target != plan.Receipt) && doc.RegistryDatabase == nil {
			return doc, nil, empty, registry.ErrConflict
		}
		var x planIntent
		if json.Unmarshal([]byte(plan.Request.Payload), &x) != nil || x.Schema != 1 || x.Input.Name != plan.Request.Alias {
			return doc, nil, empty, registry.ErrConflict
		}
		if x.Input.KeyAlias != "" {
			if _, e = local.checkLocal(x); e != nil {
				return doc, nil, empty, e
			}
		}
		prior = plan.Receipt
	}
	if prior != head {
		return doc, nil, empty, registry.ErrConflict
	}
	q, err := s.store.LoadProposal(head.Candidate)
	if err != nil {
		return doc, nil, empty, err
	}
	selection, err := encodeIssuerSelection(q.Spec)
	if err != nil {
		return doc, nil, empty, err
	}
	if head == doc.Revision {
		selection = *v.Selection
	}
	parsed, err := selection.checked(cfg, q.Spec)
	if err != nil {
		return doc, nil, empty, err
	}
	next, anchors, err := local.localSelection(q.Spec)
	if err != nil {
		return doc, nil, empty, err
	}
	next.Revision = head
	plan, err := parsed.WithSelection(q.Spec, anchors)
	return next, plan, selection, err
}
