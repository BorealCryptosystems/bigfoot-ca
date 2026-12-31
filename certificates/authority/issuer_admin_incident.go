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
// server-side, bound to the caller, revoked issuance, authority and store revision.
// Restart, revision change or expiry requires restarting the read.
func (m *IssuerAdministration) Impact(ctx context.Context, issuance uuid.UUID, token string) (ImpactPage, error) {
	var empty ImpactPage
	g, err := m.principal(ctx, false)
	if err != nil {
		return empty, err
	}
	if !g.ReadImpact {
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
	ref := registry.CompromiseRef{ID: issuance, Source: registry.RevocationCompromise}
	record, err := s.Compromise(ref)
	if err != nil {
		return empty, err
	}
	if record.Declaration.Key != key.Digest() {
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
		if !ok || previous.owner != g.AdminID || previous.issuance != issuance {
			m.pages.Unlock()
			return empty, registry.ErrMissing
		}
		pos = previous.position
	}
	m.pages.Unlock()
	// The registry compares authority, epoch, revision and revocation block version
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
			if c.issuance == issuance && c.position == next {
				page.Cursor = k
				return page, nil
			}
		}
		if active >= m.pageQuota {
			return empty, registry.ErrConflict
		}
		page.Cursor = rand.Text()
		m.cursors[page.Cursor] = issuerCursor{owner: g.AdminID, issuance: issuance, position: next, expires: now.Add(m.runtime.owner.lifetime)}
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
	if err != nil {
		return out, err
	}
	if !g.ReadStatus {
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
