// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package conversion reconciles a frozen local 0.4 certificate authority
// into a fresh registry. It is an offline, operator-authorized boundary.
// Never run it on an active service or use the source as a destination.
package conversion

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/google/uuid"
)

// Inventory identifies a complete read of the sealed copy. Authority may
// be nil only for a legacy binding to the public issuer certificate.
type Inventory struct {
	Security      SecurityCounts
	AdminDigest   registry.Digest
	AdminApproval registry.Digest
	Digest        registry.Digest
	Authority     uuid.UUID
	Issuer        registry.Digest
	Leaves        int
	Revocations   int
	Orders        int
	Operations    int
	HasList       bool
	ListNumber    int64
	Unknown       []string
}

// Inspect reads the source without creating a destination. Unknown entries
// are blockers. The operator independently approves the inventory and the
// mapping to an authority UUID before calling Convert.
func Inspect(src Source) (Inventory, error) {
	snap, err := readSource(src)
	return inventoryOf(snap), err
}

func inventoryOf(snap *sourceSnapshot) Inventory {
	if snap == nil {
		return Inventory{Unknown: []string{"unverified source"}}
	}
	i := Inventory{
		Security: snap.securityCounts(), AdminDigest: snap.AdminDigest, AdminApproval: snap.AdminApproval,
		Digest: snap.Inventory, Authority: snap.Authority, Issuer: snap.IssuerHash,
		Leaves: len(snap.Certificates), Revocations: len(snap.Revocations),
		Orders: snap.Orders.count(), Operations: len(snap.RA), Unknown: slices.Clone(snap.Unknown),
	}
	if snap.CRL != nil {
		i.HasList = true
		i.ListNumber = snap.CRL.Number
	}
	return i
}

// Issuer is one proven historical path, with the trust anchor first and the
// issuing CA last. The first path in a Plan names the original active CA.
// At is the authenticated path validation instant. Bound is the last number
// consumed, not necessarily published, under the independently approved
// inventory. Use "0" when none was consumed. An empty bound is permitted
// only for an issuer without a CRL distribution point.
type Issuer struct {
	Generation uuid.UUID
	KeyRef     registry.Digest
	Anchor     registry.Digest
	Chain      [][]byte
	At         time.Time
	IDP        string
	Aliases    []string
	Bound      string
}

// LeafBinding supplies the immutable facts unavailable from the leaf alone.
// Its evidence must authenticate this exact leaf and complete historical
// chain. Prior issuances precede their successors in the approved plan.
type LeafBinding struct {
	ID          uuid.UUID
	Serial      string
	Fingerprint registry.Digest
	Path        registry.Path
	Principal   registry.Digest
	Profile     registry.Digest
	Evidence    registry.Digest
	At          time.Time
	Operation   registry.Operation
	Previous    uuid.UUID
}

// Plan binds an explicit operator-approved attribution to one frozen source.
// Approval identifies the protected decision including chain assignments,
// excluded former writers, existing obligations and historical key custody.
// No inference of absence is allowed from incomplete inventory.
type Plan struct {
	Inventory     registry.Digest
	Authority     uuid.UUID
	Approval      registry.Digest
	Configuration registry.Digest
	CSR           []byte
	Issuers       []Issuer
	Leaves        []LeafBinding
	Orders        []OrderDecision
}

// Report contains only public references and bounded diagnostics. Config
// is returned only for a sealed and independently reopened target. After
// verifies each planned record, every generation's obligations and scope
// counters, plus totals updated atomically by actual destination inserts.
// It does not count arbitrary unindexed bytes on disk. The digest fields
// identify the frozen source as read back from the archived report. Retain
// the original frozen inventory outside the target as rollback evidence.
type Report struct {
	Before  Inventory
	After   Inventory
	Orders  []OrderResolution
	Config  registry.Config
	ACME    registry.Digest
	Unknown []string
}

// ErrUnresolved prevents cutover. Discard the isolated target and reconcile
// the original copy before starting with a different, unused directory.
var ErrUnresolved = errors.New("conversion: unresolved evidence prevents cutover")

type importJob struct {
	snap     *sourceSnapshot
	config   registry.Config
	plan     Plan
	paths    map[registry.Path]registry.Digest
	owners   map[uuid.UUID]registry.Path
	issued   map[registry.Digest]registry.Path
	bySerial map[string]LeafBinding
	report   Report
}

func (j *importJob) stop(reason string, err error) (Report, error) {
	j.report.Config = registry.Config{}
	j.report.Unknown = append(j.report.Unknown, reason)
	return j.report, err
}

// Convert stages a fresh sibling site. The caller is the authorized local
// conversion owner and must independently authenticate the approval, freeze
// and original custody. The directory and its ancestors must be controlled
// by that owner. A successful seal is the irreversible cutover boundary.
// Before sealing, an interrupted target can only be discarded. After sealing
// never reopen the old store for writing, even on a lost acknowledgement.
func Convert(ctx context.Context, src Source, dir string, p Plan, prove registry.PossessionCheck) (Report, error) {
	var j importJob
	if err := j.prepare(ctx, src, dir, p, prove); err != nil {
		return j.report, err
	}
	if err := j.validate(ctx, src, dir, true); err != nil {
		return j.stop("cutover", err)
	}
	return j.confirm(ctx, src, dir)
}

func (j *importJob) prepare(ctx context.Context, src Source, dir string, p Plan, prove registry.PossessionCheck) error {
	*j = importJob{
		plan: p, paths: make(map[registry.Path]registry.Digest),
		owners: make(map[uuid.UUID]registry.Path), issued: make(map[registry.Digest]registry.Path),
		bySerial: make(map[string]LeafBinding),
	}
	if ctx == nil {
		return j.fail("missing context", registry.ErrInvalid)
	}
	if err := ctx.Err(); err != nil {
		return j.fail("cancelled", err)
	}
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || !sourceOutside(src.Path, dir) ||
		src.WitnessPath != "" && !sourceOutside(src.WitnessPath, dir) || prove == nil {
		return j.fail("isolated target", registry.ErrInvalid)
	}
	if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
		return j.fail("target already exists", registry.ErrConflict)
	}
	snap, err := readSource(src)
	j.report.Before = inventoryOf(snap)
	if err != nil {
		return j.fail("source inventory", err)
	}
	j.snap = snap
	if len(snap.Unknown) != 0 || p.Inventory != snap.Inventory || p.Authority == uuid.Nil ||
		snap.Authority != uuid.Nil && p.Authority != snap.Authority || p.Approval == (registry.Digest{}) ||
		len(p.Issuers) == 0 || len(p.Issuers) > registry.MaxPlanIssuers ||
		len(p.Leaves) != len(snap.Certificates) || len(p.Orders) > snap.Orders.count() {
		return j.fail("authority or inventory", ErrUnresolved)
	}
	if err := p.checkCRLBounds(snap); err != nil {
		return j.fail("issuer CRL numbering bound", err)
	}
	if err := p.checkBounds(src.Limits); err != nil {
		return j.fail("mapping bounds", err)
	}
	// Bind the intent to this exact authorized mapping and freeze. Never
	// substitute a second mapping after creating the site.
	raw, err := json.Marshal(struct {
		Freeze         registry.Digest
		Administration registry.Digest
		Plan           Plan
	}{src.Freeze, snap.AdminApproval, p})
	if err != nil {
		return j.fail("mapping", registry.ErrInvalid)
	}
	seal := sha256.Sum256(raw)
	// Retain only owned inputs across calls into the possession provider.
	j.plan = p.snapshot()
	site, err := registry.BeginConversion(dir, src.Engine, p.Issuers[0].KeyRef, p.Configuration, seal, p.Authority)
	if err != nil {
		return j.fail("intent", err)
	}
	j.config, err = registry.Resume(dir, site, j.plan.CSR, prove)
	if err != nil {
		return j.fail("issuer possession", err)
	}
	if err = ctx.Err(); err != nil {
		return j.fail("cancelled", err)
	}
	if err = j.stage(ctx, src, dir); err != nil {
		return j.fail("staging or reconciliation", err)
	}
	return nil
}

func (j *importJob) fail(reason string, err error) error {
	_, err = j.stop(reason, err)
	return err
}

func (j *importJob) confirm(ctx context.Context, src Source, dir string) (Report, error) {
	// Never recommend a retry if the seal may have been committed.
	if err := j.validate(ctx, src, dir, false); err != nil {
		return j.stop("inspect sealed target", errors.Join(registry.ErrUncertain, err))
	}
	j.report.Config = j.config
	return j.report, nil
}

func (j *importJob) stage(ctx context.Context, src Source, dir string) (out error) {
	s, err := registry.OpenConversion(dir, j.config)
	if err != nil {
		return err
	}
	defer func() {
		if s.Close() != nil {
			out = registry.ErrUncertain
		}
	}()
	if err = j.register(s); err != nil {
		return err
	}
	if err = j.importLeaves(ctx, s); err != nil {
		return err
	}
	if err = j.importStatus(ctx, s); err != nil {
		return err
	}
	orders, err := reconcileOrders(j.snap.Orders, src.Seal, true, j.plan.Orders, j.issued)
	j.report.Orders = orders
	if err != nil {
		return err
	}
	for _, r := range orders {
		if r.Path != (registry.Path{}) {
			if _, ok := j.paths[r.Path]; !ok {
				return ErrOrderConflict
			}
		}
		if err = archive(s, registry.OrderArchive, r.Order, r, true); err != nil {
			return err
		}
	}
	j.report.ACME, err = stageOrders(ctx, dir, src.Engine, j.snap, orders)
	if err != nil {
		return err
	}
	return archive(s, registry.InventoryArchive, j.config.Site.Source, j.summary(), true)
}

type conversionSummary struct {
	Inventory Inventory
	Accounts  registry.Digest
	Approval  registry.Digest
}

func (j *importJob) summary() conversionSummary {
	return conversionSummary{Inventory: j.report.Before, Accounts: j.report.ACME, Approval: j.plan.Approval}
}

func archive(s *registry.Store, kind registry.ArchiveKind, key registry.Digest, v any, create bool) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return registry.ErrInvalid
	}
	if create {
		return s.ImportEvidence(kind, key, raw)
	}
	got, err := s.ImportedEvidence(kind, key)
	if err != nil || !bytes.Equal(got, raw) {
		return ErrUnresolved
	}
	return nil
}

// Bound variable-length fields before hashing or copying the plan. The
// caller already supplied an inventory-specific byte ceiling. Count all
// repeated DER inputs against it, including shared anchors.
func (p Plan) checkBounds(l SourceLimits) error {
	left := l.MaxBytes
	if len(p.CSR) == 0 || len(p.CSR) > left || len(p.CSR) > 1<<20 {
		return registry.ErrInvalid
	}
	left -= len(p.CSR)
	for _, i := range p.Issuers {
		if _, err := i.Reference(); err != nil || len(i.Aliases) > 15 || len(i.IDP) > 2048 || len(i.Bound) > 48 {
			return registry.ErrInvalid
		}
		for _, url := range i.Aliases {
			if len(url) > 2048 {
				return registry.ErrInvalid
			}
		}
		for _, raw := range i.Chain {
			if len(raw) > left {
				return registry.ErrInvalid
			}
			left -= len(raw)
		}
	}
	for _, b := range p.Leaves {
		if len(b.Serial) > 48 || len(b.Operation) > 32 {
			return registry.ErrInvalid
		}
	}
	for _, order := range p.Orders {
		if len(order.Action) > len(OrderInvalidated) {
			return registry.ErrInvalid
		}
	}
	return nil
}

func (p Plan) snapshot() Plan {
	p.CSR = bytes.Clone(p.CSR)
	p.Leaves = slices.Clone(p.Leaves)
	p.Orders = slices.Clone(p.Orders)
	p.Issuers = slices.Clone(p.Issuers)
	for n := range p.Issuers {
		i := &p.Issuers[n]
		i.Aliases = slices.Clone(i.Aliases)
		i.Chain = slices.Clone(i.Chain)
		for k := range i.Chain {
			i.Chain[k] = bytes.Clone(i.Chain[k])
		}
	}
	return p
}
