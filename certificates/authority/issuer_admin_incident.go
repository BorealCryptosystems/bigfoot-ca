// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/google/uuid"
)

// SubjectIncident binds a public identifier to the exact material confirmed
// by the administrator. The evidence digest, actor and time are derived
// locally. The administrative adapter never accepts public key bytes.
type SubjectIncident struct {
	ID, Issuance, Authority     uuid.UUID
	Epoch, Revision, KeyVersion uint64
	Key, Component              registry.Digest
}

func fingerprintText(d registry.Digest) string { return hex.EncodeToString(d[:]) }

func (m *IssuerAdministration) object(g IssuerAdminGrant, id uuid.UUID) (registry.Request, error) {
	s := m.runtime.owner.store
	v, err := s.Issuance(id)
	if err != nil {
		return registry.Request{}, err
	}
	r := v.Request
	if g.TargetProvisioner == "" || r.Provisioner != sha256.Sum256([]byte(g.TargetProvisioner)) || r.Protocol == registry.RA {
		return registry.Request{}, registry.ErrMissing
	}
	return r, nil
}

func incidentProof(g IssuerAdminGrant, id uuid.UUID, key registry.Digest) registry.Digest {
	return sha256.Sum256([]byte("subject-incident/v1\x00" + g.Authority.String() + "\x00" + g.TargetProvisioner + "\x00" + id.String() + "\x00" + fingerprintText(key)))
}

// DeclareSubject blocks the full subject or one confirmed component.
// The registry revalidates the role and revision at commitment. No proof
// of revocation or publication is implied by an incident declaration.
func (m *IssuerAdministration) DeclareSubject(ctx context.Context, in SubjectIncident) error {
	g, err := m.principal(ctx, false)
	if err != nil || !g.DeclareSubject {
		return ErrIssuerPermission
	}
	if in.Authority != g.Authority {
		return registry.ErrMissing
	}
	r, err := m.object(g, in.Issuance)
	if err != nil {
		return err
	}
	key, err := identity.ParseSPKI(r.SPKI)
	if err != nil {
		return registry.ErrStore
	}
	if key.Digest() != in.Key {
		return registry.ErrMissing
	}
	s := m.runtime.owner.store
	d := registry.CompromiseDeclaration{
		ID: in.ID, Authority: g.Authority, Epoch: in.Epoch, Revision: in.Revision, KeyVersion: in.KeyVersion,
		Key: in.Key, Component: in.Component, Actor: g.actor(), Proof: incidentProof(g, in.Issuance, in.Key),
	}
	ref := registry.CompromiseRef{ID: in.ID, Source: registry.SubjectDeclaration}
	// Repeat only the acknowledgement of an identical authenticated decision.
	// The original registration time is assigned by the server.
	if saved, err := s.Compromise(ref); err == nil {
		d.At = saved.Declaration.At
		if d != saved.Declaration {
			return registry.ErrConflict
		}
		return nil
	} else if !errors.Is(err, registry.ErrMissing) {
		return err
	}
	status, err := s.KeyStatus(key)
	if err != nil {
		return err
	}
	if in.Epoch != status.Epoch || in.Revision != status.Revision || in.KeyVersion != status.Version {
		return registry.ErrConflict
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	d.At = time.Now().UTC()
	return s.DeclareCompromise(r.SPKI, d)
}

// ImpactItem describes a reservation. No fingerprint means there is no
// verified result at observation time. It never asserts revocation.
type ImpactItem struct {
	Issuance    uuid.UUID `json:"issuanceId"`
	Generation  uuid.UUID `json:"generation"`
	Serial      string    `json:"serial"`
	Fingerprint string    `json:"certificateSHA256,omitempty"`
}

type ImpactPage struct {
	Items  []ImpactItem `json:"items"`
	Cursor string       `json:"cursor,omitempty"`
}

// Impact pages are limited to 32 index reads. Opaque positions remain
// server-side, bound to the caller, incident, authority and store revision.
// Restart, revision change or expiry requires restarting the read.
func (m *IssuerAdministration) Impact(ctx context.Context, id, issuance uuid.UUID, token string) (ImpactPage, error) {
	var empty ImpactPage
	g, err := m.principal(ctx, false)
	if err != nil || !g.ReadImpact {
		return empty, ErrIssuerPermission
	}
	r, err := m.object(g, issuance)
	if err != nil {
		return empty, err
	}
	key, err := identity.ParseSPKI(r.SPKI)
	if err != nil {
		return empty, registry.ErrStore
	}
	s := m.runtime.owner.store
	ref := registry.CompromiseRef{ID: id, Source: registry.SubjectDeclaration}
	record, err := s.Compromise(ref)
	if err != nil {
		return empty, err
	}
	if record.Declaration.Proof != incidentProof(g, issuance, key.Digest()) || record.Declaration.Key != key.Digest() {
		return empty, registry.ErrMissing
	}
	now := time.Now()
	var pos registry.ImpactCursor
	m.pages.Lock()
	for k, c := range m.cursors {
		if !now.Before(c.expires) {
			delete(m.cursors, k)
		}
	}
	if token != "" {
		previous, ok := m.cursors[token]
		if !ok || previous.owner != g.AdminID || previous.incident != id || previous.issuance != issuance {
			m.pages.Unlock()
			return empty, registry.ErrMissing
		}
		pos = previous.position
	}
	m.pages.Unlock()
	// The registry compares authority, epoch, revision and incident version
	// inside the very transaction which scans the next index entries.
	items, next, err := s.KeyImpacts(ref, pos, 32)
	if token != "" && errors.Is(err, registry.ErrInvalid) {
		m.pages.Lock()
		delete(m.cursors, token)
		m.pages.Unlock()
		return empty, registry.ErrMissing
	}
	if err != nil {
		return empty, err
	}
	page := ImpactPage{Items: make([]ImpactItem, 0, len(items))}
	for _, item := range items {
		if err = ctx.Err(); err != nil {
			return empty, err
		}
		v, err := s.Issuance(item.ID)
		if err != nil {
			return empty, err
		}
		if v.Request.Protocol == registry.RA || v.Request.Provisioner != r.Provisioner {
			continue
		}
		row := ImpactItem{Issuance: item.ID, Generation: item.Generation, Serial: item.Serial}
		if item.Fingerprint != (registry.Digest{}) {
			row.Fingerprint = fingerprintText(item.Fingerprint)
		}
		page.Items = append(page.Items, row)
	}
	m.pages.Lock()
	defer m.pages.Unlock()
	// Retire a consumed position even at end of scan. A caller that lost
	// the response can restart the read without repeating a mutation.
	if token != "" {
		delete(m.cursors, token)
	}
	if next != (registry.ImpactCursor{}) {
		active := 0
		for k, c := range m.cursors {
			if c.owner != g.AdminID {
				continue
			}
			active++
			if c.incident == id && c.issuance == issuance && c.position == next {
				page.Cursor = k
				return page, nil
			}
		}
		if active >= m.pageQuota {
			return empty, registry.ErrConflict
		}
		page.Cursor = rand.Text()
		m.cursors[page.Cursor] = issuerCursor{owner: g.AdminID, incident: id, issuance: issuance, position: next, expires: now.Add(m.runtime.owner.lifetime)}
	}
	return page, nil
}

// IssuanceView separates the signed effect from revocation and CRL coverage.
// DER, attribution and any enrollment proof stay in the local store.
type IssuanceView struct {
	ImpactItem
	State      registry.EffectState   `json:"state"`
	Delivery   registry.DeliveryState `json:"delivery"`
	Version    uint64                 `json:"version"`
	Key        string                 `json:"keySHA256"`
	KeyVersion uint64                 `json:"keyVersion"`
	Blocked    bool                   `json:"blocked"`
	Authority  uuid.UUID              `json:"authority"`
	Epoch      uint64                 `json:"epoch"`
	Revision   uint64                 `json:"revision"`
	Revoked    bool                   `json:"revoked"`
	Covered    bool                   `json:"covered"`
	ListNumber string                 `json:"crlNumber,omitempty"`
	ListSHA256 string                 `json:"crlSHA256,omitempty"`
}

func (m *IssuerAdministration) Status(ctx context.Context, id uuid.UUID) (IssuanceView, error) {
	var out IssuanceView
	g, err := m.principal(ctx, false)
	if err != nil || !g.ReadStatus {
		return out, ErrIssuerPermission
	}
	r, err := m.object(g, id)
	if err != nil {
		return out, err
	}
	o := m.runtime.owner
	s := o.store
	obs, err := o.guard.Observe(s, id)
	if err != nil {
		return out, err
	}
	key, err := identity.ParseSPKI(r.SPKI)
	if err != nil {
		return out, registry.ErrStore
	}
	status, err := s.KeyStatus(key)
	if err != nil {
		return out, err
	}
	out.ImpactItem = ImpactItem{Issuance: id, Generation: r.Path.Generation, Serial: r.Serial}
	out.State, out.Delivery, out.Version = obs.State, obs.Delivery, obs.Version
	out.Key, out.KeyVersion, out.Blocked = fingerprintText(status.Key), status.Version, status.Blocked
	out.Authority, out.Epoch, out.Revision = status.Authority, status.Epoch, status.Revision
	if obs.Fingerprint != (registry.Digest{}) {
		out.Fingerprint = fingerprintText(obs.Fingerprint)
	}
	rev, err := s.Revocation(id)
	if errors.Is(err, registry.ErrMissing) {
		return out, nil
	}
	if err != nil {
		return IssuanceView{}, err
	}
	h, err := s.CRLStatus(rev.Scope)
	if err != nil {
		return IssuanceView{}, err
	}
	out.Revoked = true
	out.Covered = h.Published.Covered >= rev.Sequence
	if h.Published.Number != "" {
		out.ListNumber = h.Published.Number
		out.ListSHA256 = fingerprintText(h.Published.Fingerprint)
	}
	return out, nil
}
