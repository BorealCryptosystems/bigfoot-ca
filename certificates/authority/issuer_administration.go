// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/google/uuid"
	"github.com/smallstep/linkedca"
)

var ErrIssuerPermission = errors.New("issuer administration permission required")

// IssuerAdminGrant is local configuration, never accepted in HTTP requests.
// AdminAuthority identifies the administrative database namespace. The issuer
// authority UUID is checked separately. Key operations are always scoped to
// one provisioner. Global operations additionally require a super admin.
type IssuerAdminGrant struct {
	ReadPopulations       bool      `json:"readPopulations,omitempty"`
	SimulatePopulations   bool      `json:"simulatePopulations,omitempty"`
	ProposePopulations    bool      `json:"proposePopulations,omitempty"`
	ApprovePopulations    bool      `json:"approvePopulations,omitempty"`
	ActivatePopulations   bool      `json:"activatePopulations,omitempty"`
	EmergencyPopulations  bool      `json:"emergencyPopulations,omitempty"`
	MovePopulations       bool      `json:"movePopulations,omitempty"`
	ExemptPopulations     bool      `json:"exemptPopulations,omitempty"`
	PreparePlan           bool      `json:"preparePlan,omitempty"`
	LoadPlan              bool      `json:"loadPlan,omitempty"`
	PublishPlan           bool      `json:"publishPlan,omitempty"`
	Authority             uuid.UUID `json:"authority"`
	AdminAuthority        string    `json:"adminAuthority"`
	AdminID               string    `json:"adminId"`
	LoginProvisioner      string    `json:"loginProvisioner"`
	TargetProvisioner     string    `json:"targetProvisioner,omitempty"`
	Read                  bool      `json:"read,omitempty"`
	Validate              bool      `json:"validate,omitempty"`
	Activate              bool      `json:"activate,omitempty"`
	Restrict              bool      `json:"restrict,omitempty"`
	Retire                bool      `json:"retire,omitempty"`
	AllowException        bool      `json:"allowException,omitempty"`
	ReadImpact            bool      `json:"readImpact,omitempty"`
	ReadStatus            bool      `json:"readStatus,omitempty"`
	RotateJWK             bool      `json:"rotateJWK,omitempty"`
	UpdateACMEReplacement bool      `json:"updateACMEReplacement,omitempty"`
}

// IssuerAdministration is bound to one runtime. Slots hold only locally
// approved candidates. A successful Stage transfers exclusive ownership to
// this object until activation or withdrawal. No remote request opens a key.
type IssuerAdministration struct {
	plans     atomic.Pointer[IssuerPlanExecutor]
	runtime   *IssuerRuntime
	grants    map[string]IssuerAdminGrant
	stage     sync.Mutex
	pending   *IssuerCandidate
	pages     sync.Mutex
	pageQuota int
	cursors   map[string]issuerCursor
}

type issuerCursor struct {
	owner    string
	issuance uuid.UUID
	position registry.ImpactCursor
	expires  time.Time
}

func adminLabel(v string) bool {
	return v != "" && len(v) <= registry.MaxProvisionerBytes && utf8.ValidString(v) && strings.TrimSpace(v) == v && !strings.ContainsAny(v, "\x00\n\r")
}

// EnableAdministration installs immutable grants once. The operator must
// close the runtime before replacing its local access policy.
func (r *IssuerRuntime) EnableAdministration(grants []IssuerAdminGrant) (*IssuerAdministration, error) {
	if r == nil || r.owner == nil || len(grants) == 0 || len(grants) > registry.MaxPlanBindings {
		return nil, registry.ErrInvalid
	}
	o := r.owner
	o.write.Lock()
	defer o.write.Unlock()
	if o.closed || o.administration.Load() != nil {
		return nil, registry.ErrConflict
	}
	m := &IssuerAdministration{runtime: r, grants: make(map[string]IssuerAdminGrant), cursors: make(map[string]issuerCursor)}
	for _, g := range grants {
		if g.Authority != o.store.AuthorityID() || !adminLabel(g.AdminAuthority) || !adminLabel(g.AdminID) || !adminLabel(g.LoginProvisioner) ||
			(g.ReadImpact || g.ReadStatus || g.RotateJWK || g.UpdateACMEReplacement) && !adminLabel(g.TargetProvisioner) ||
			(g.Retire || g.Restrict || g.AllowException) && !g.Activate {
			return nil, registry.ErrInvalid
		}
		if _, exists := m.grants[g.AdminID]; exists {
			return nil, registry.ErrInvalid
		}
		m.grants[g.AdminID] = g
	}
	readers := 0
	for _, grant := range m.grants {
		if grant.ReadImpact {
			readers++
		}
	}
	// Split the existing global bound so one principal cannot starve another.
	m.pageQuota = registry.MaxPlanBindings / max(1, readers)
	o.administration.Store(m)
	return m, nil
}

// IssuerAdministration returns nil when this authority has no local grants.
func (a *Authority) IssuerAdministration() *IssuerAdministration {
	if a == nil || a.issuerRuntime == nil || a.issuerRuntime.owner == nil {
		return nil
	}
	return a.issuerRuntime.owner.administration.Load()
}

func (m *IssuerAdministration) principal(ctx context.Context, global bool) (IssuerAdminGrant, error) {
	var empty IssuerAdminGrant
	if m == nil || ctx == nil || ctx.Err() != nil {
		return empty, ErrIssuerPermission
	}
	snap := m.runtime.snapshot()
	if snap == nil {
		return empty, ErrIssuerPermission
	}
	actor, ok := linkedca.AdminFromContext(ctx)
	if !ok || actor == nil || actor.DeletedAt != nil && !actor.DeletedAt.AsTime().IsZero() || actor.Type != linkedca.Admin_SUPER_ADMIN && (global || actor.Type != linkedca.Admin_ADMIN) {
		return empty, ErrIssuerPermission
	}
	g, ok := m.grants[actor.Id]
	if !ok || actor.AuthorityId != g.AdminAuthority || actor.ProvisionerId != g.LoginProvisioner || g.Authority != m.runtime.owner.store.AuthorityID() {
		return empty, ErrIssuerPermission
	}
	if err := snap.lists.checkPin(); err != nil {
		return empty, err
	}
	return g, nil
}

func (g IssuerAdminGrant) actor() registry.Digest {
	return sha256.Sum256([]byte("issuer-admin/v1\x00" + g.Authority.String() + "\x00" + g.AdminAuthority + "\x00" + g.AdminID + "\x00" + g.LoginProvisioner))
}

// Stage retains a single pending revision prepared by the local operator.
// Ownership of the supplied catalog and immutable request data transfers
// only on success. Never reuse or mutate them after transfer.
func (m *IssuerAdministration) Stage(c IssuerCandidate) error {
	if m == nil || c.Keys == nil || c.Activation.Signers != nil {
		return registry.ErrInvalid
	}
	m.stage.Lock()
	defer m.stage.Unlock()
	o := m.runtime.owner
	o.write.Lock()
	defer o.write.Unlock()
	a := c.Activation
	current := o.current.Load()
	if o.closed || current == nil || m.pending != nil || current.revision != a.Expected || current.lists.signers.SharesOwner(c.Keys) ||
		a.Authority != o.store.AuthorityID() || a.Epoch != o.store.Epoch() {
		return registry.ErrConflict
	}
	proposal, err := o.store.LoadProposal(a.Candidate)
	if err != nil {
		return err
	}
	if proposal.Approval != a.Approval || proposal.Policy != a.Policy || proposal.Expected != a.Expected.Number || proposal.Previous != a.Expected.Candidate {
		return registry.ErrConflict
	}
	m.pending = &c
	return nil
}

// Withdraw closes a pending catalog without changing the committed revision.
func (m *IssuerAdministration) Withdraw() error {
	if m == nil {
		return registry.ErrInvalid
	}
	m.stage.Lock()
	defer m.stage.Unlock()
	if m.pending == nil {
		return nil
	}
	c := m.pending
	m.pending = nil
	return c.Keys.Close()
}
