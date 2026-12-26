// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/google/uuid"
)

// ErrInventoryLimit means no complete inventory was returned. A truncated
// inventory must never be used as evidence that a dependency is absent.
var ErrInventoryLimit = errors.New("registry: inventory read limit exceeded")

// InventoryLimits bounds visited rows and selected decoding bytes, including
// point reads needed to validate references. Both values must be positive. Limits
// apply before decoding; reaching one returns no partial inventory.
type InventoryLimits struct {
	MaxRows  int
	MaxBytes int64
}

// PublicInventory is a local operator projection of one consistent snapshot.
// It contains no principal, account, token, provider reference or private key.
// Its paths describe recorded issuance dependencies, not client acceptance.
// Callers must authorize local inventory access before invoking this API.
type PublicInventory struct {
	ReadCost  InventoryReadCost
	Authority uuid.UUID
	Epoch     uint64
	Revision  Revision
	Anchors   []InventoryCertificate
	Paths     []InventoryPath
	Issuances []InventoryIssuance
	CRLs      []InventoryCRL
}

type InventoryPath struct {
	Path         Path
	Certificates []InventoryCertificate
}

// InventoryIssuance distinguishes a reserved or uncertain serial from a
// verified certificate. Leaf is absent unless an original receipt exists.
// Delivery describes the adapter release only, never peer acknowledgement.
type InventoryIssuance struct {
	ID         uuid.UUID
	Path       Path
	Serial     string
	Protocol   Protocol
	Operation  Operation
	Previous   uuid.UUID
	State      EffectState
	Delivery   *DeliveryState
	Historical bool
	Leaf       *InventoryCertificate
	Revocation *InventoryRevocation
}

// InventoryRevocation separates a durable decision from confirmed CRL
// coverage. Coverage is historical and does not imply freshness at a client.
type InventoryRevocation struct {
	Scope        Digest
	Sequence     uint64
	Covered      bool
	Conservatory bool
}

// InventoryCRL omits producer grants and attribution. Published zero values
// mean no confirmed readback. An old confirmed proof remains visible.
type InventoryCRL struct {
	Scope       Digest
	Owner       Path
	URLs        []string
	Phase       CRLPhase
	Decisions   uint64
	Number      string
	Fingerprint Digest
	Covered     uint64
	ThisUpdate  time.Time
	NextUpdate  time.Time
}

// Inventory reads without changing effects, delivery, trust or CRL state.
// It does not enumerate other stores or perform any network operation.
func (s *Store) Inventory(ctx context.Context, limits InventoryLimits) (PublicInventory, error) {
	if ctx == nil || limits.MaxRows < 1 || limits.MaxBytes < 1 {
		return PublicInventory{}, ErrInvalid
	}
	var out PublicInventory
	err := s.run(false, func(tx transaction) error {
		var err error
		out, err = s.publicInventory(ctx, tx, limits)
		return err
	})
	if err != nil {
		return PublicInventory{}, err
	}
	if err := ctx.Err(); err != nil {
		return PublicInventory{}, err
	}
	return out, nil
}

func inventoryReader(ctx context.Context, tx transaction, limits InventoryLimits, inline func([]byte) bool) (transaction, *InventoryReadCost, func() error) {
	var failure error
	cost := new(InventoryReadCost)
	charge := func(k, v []byte, decode bool) error {
		if err := ctx.Err(); err != nil {
			failure = err
			return err
		}
		next := int64(len(k))
		if decode {
			next += int64(len(v))
		}
		if cost.Rows >= int64(limits.MaxRows) {
			failure = &InventoryLimitError{Dimension: "rows", Limit: int64(limits.MaxRows), Consumed: cost.Rows, Next: 1}
			return failure
		}
		if next > limits.MaxBytes-cost.Bytes {
			failure = &InventoryLimitError{Dimension: "bytes", Limit: limits.MaxBytes, Consumed: cost.Bytes, Next: next}
			return failure
		}
		if len(k) == 0 || len(k) > maxIndexKey || len(v) > maxRecord {
			return ErrStore
		}
		cost.Rows++
		cost.Bytes += next
		return nil
	}
	reader := transaction{
		get: func(k []byte) ([]byte, error) {
			if err := ctx.Err(); err != nil {
				failure = err
				return nil, err
			}
			v, err := tx.get(k)
			if budgetErr := charge(k, v, true); budgetErr != nil {
				return nil, budgetErr
			}
			return v, err
		},
		walk: func(visit func([]byte, []byte) error) error {
			return tx.walk(func(k, v []byte) error {
				if err := charge(k, v, inline(k)); err != nil {
					return err
				}
				return visit(k, v)
			})
		},
	}
	return reader, cost, func() error { return failure }
}

func (s *Store) publicInventory(ctx context.Context, tx transaction, limits InventoryLimits) (out PublicInventory, err error) {
	var readFailure func() error
	idx := s.config.index
	var cost *InventoryReadCost
	tx, cost, readFailure = inventoryReader(ctx, tx, limits, func(k []byte) bool {
		return bytes.HasPrefix(k, idx("anchor")) || bytes.HasPrefix(k, idx("chain"))
	})
	defer func() {
		if failure := readFailure(); failure != nil {
			out, err = PublicInventory{}, failure
		}
	}()
	out = PublicInventory{Authority: s.config.Site.Authority, Epoch: s.config.Epoch}
	out.Revision, _, err = s.active(tx)
	if err != nil {
		return PublicInventory{}, err
	}
	err = tx.walk(func(k, raw []byte) error {
		switch {
		case bytes.HasPrefix(k, idx("anchor")):
			parts, err := decode(k, 4)
			if err != nil || len(parts[3]) != 32 {
				return ErrStore
			}
			cert, err := inventoryCertificate(raw)
			if err != nil || !bytes.Equal(cert.Fingerprint[:], parts[3]) || !cert.IsCA {
				return ErrStore
			}
			out.Anchors = append(out.Anchors, cert)
		case bytes.HasPrefix(k, idx("chain")):
			parts, err := decode(k, 4)
			var rec pathRecord
			if err != nil || len(parts[3]) != 32 || canonical(raw, &rec) != nil || len(rec.Certificates) == 0 {
				return ErrStore
			}
			p := Path{Generation: rec.Generation, Chain: Digest(parts[3]), Version: rec.Certificates[len(rec.Certificates)-1]}
			chain, err := s.chain(tx, p)
			if err != nil {
				return err
			}
			path := InventoryPath{Path: p}
			for _, der := range chain.DER {
				cert, err := inventoryCertificate(der)
				if err != nil || !cert.IsCA {
					return ErrStore
				}
				path.Certificates = append(path.Certificates, cert)
			}
			out.Paths = append(out.Paths, path)
		case bytes.HasPrefix(k, idx("reservation")):
			parts, err := decode(k, 4)
			if err != nil || len(parts[3]) != 16 {
				return ErrStore
			}
			item, err := s.inventoryIssuance(tx, uuid.UUID(parts[3]))
			if err != nil {
				return err
			}
			out.Issuances = append(out.Issuances, item)
		case bytes.HasPrefix(k, idx("crl-head")):
			parts, err := decode(k, 4)
			if err != nil || len(parts[3]) != 32 {
				return ErrStore
			}
			h, err := s.crlHead(tx, Digest(parts[3]))
			if err != nil {
				return err
			}
			out.CRLs = append(out.CRLs, InventoryCRL{
				Scope: h.Scope, Owner: h.Policy.Owner, Phase: h.Phase,
				URLs:      append([]string{h.Policy.IDP}, h.Policy.Aliases...),
				Decisions: h.Sequence, Number: h.Published.Number,
				Fingerprint: h.Published.Fingerprint, Covered: h.Published.Covered,
				ThisUpdate: h.Published.ThisUpdate, NextUpdate: h.Published.NextUpdate,
			})
		}
		return nil
	})
	if err != nil {
		return PublicInventory{}, err
	}
	paths := make(map[Path]bool, len(out.Paths))
	for _, path := range out.Paths {
		paths[path.Path] = true
	}
	for _, item := range out.Issuances {
		if !paths[item.Path] {
			return PublicInventory{}, ErrStore
		}
	}
	out.ReadCost = *cost
	return out, nil
}

func (s *Store) inventoryIssuance(tx transaction, id uuid.UUID) (InventoryIssuance, error) {
	v, err := s.reservation(tx, id)
	if err != nil {
		return InventoryIssuance{}, err
	}
	r := v.Request
	out := InventoryIssuance{ID: id, Path: r.Path, Serial: r.Serial,
		Protocol: r.Protocol, Operation: r.Operation, Previous: r.Previous, Historical: v.Historical}
	_, guarded := tx.get(s.config.index("effect-domains"))
	if guarded != nil && guarded != ErrMissing {
		return InventoryIssuance{}, guarded
	}
	_, effectErr := tx.get(s.config.index("effect", id[:]))
	if effectErr != nil && effectErr != ErrMissing {
		return InventoryIssuance{}, effectErr
	}
	if effectErr == nil {
		if guarded != nil {
			return InventoryIssuance{}, ErrStore
		}
		// effect validates receipt presence/absence, fingerprint and audit step
		// for every state before the public projection below can classify it.
		e, err := s.effect(tx, v)
		if err != nil {
			return InventoryIssuance{}, err
		}
		out.State = e.State
		if e.State == EffectIssued {
			out.Delivery = &e.Delivery
		}
	} else if err := requireAbsent(tx, s.config.index("effect-step", id[:], number(1))); err != nil {
		return InventoryIssuance{}, err
	}
	result, err := s.result(tx, id)
	if err == nil {
		leaf, err := inventoryCertificate(result.Leaf)
		if err != nil || leaf.IsCA || leaf.Serial != r.Serial || leaf.Fingerprint != result.Fingerprint {
			return InventoryIssuance{}, ErrStore
		}
		key, err := identity.ParseSPKI(r.SPKI)
		if err != nil || key.Digest() != leaf.Key {
			return InventoryIssuance{}, ErrStore
		}
		out.Leaf = &leaf
		out.State = EffectIssued
	} else if err != ErrMissing {
		return InventoryIssuance{}, err
	} else if out.State == "" {
		out.State = EffectReserved
	}
	d, err := s.crlDecision(tx, id)
	if err == nil {
		h, err := s.crlHead(tx, d.Scope)
		if err != nil {
			return InventoryIssuance{}, err
		}
		link, err := read[crlDecisionLink](tx, s.config.index("crl-sequence", d.Scope[:], number(d.Sequence)))
		if err != nil || !link.matches(d) || h.Sequence < d.Sequence || !s.scopeMember(tx, h, d.Generation) {
			return InventoryIssuance{}, ErrStore
		}
		out.Revocation = &InventoryRevocation{Scope: d.Scope, Sequence: d.Sequence,
			Covered: h.Published.Covered >= d.Sequence, Conservatory: d.Conservatory}
	} else if err != ErrMissing {
		return InventoryIssuance{}, err
	}
	return out, nil
}
