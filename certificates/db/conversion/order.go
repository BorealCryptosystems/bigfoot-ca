// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package conversion

import (
	"errors"
	"slices"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/google/uuid"
)

var (
	// ErrOrderConflict denotes a contradictory inventory or operator decision.
	ErrOrderConflict = errors.New("ACME order evidence does not match the frozen source")
	// ErrOrderUncertain forbids cutover. A missing assignment is not permission
	// to use the current default, and a missing receipt cannot exclude an effect.
	ErrOrderUncertain = errors.New("ACME order requires offline reconciliation")
)

// OrderAction describes the result on the isolated target. Neither a
// suspension nor a successful conversion grants permission to sign.
type OrderAction string

const (
	OrderSuspended   OrderAction = "suspended"
	OrderAssigned    OrderAction = "assigned"
	OrderInvalidated OrderAction = "invalidated"
	OrderIssued      OrderAction = "issued"
	OrderInvalid     OrderAction = "invalid"
)

// OrderDecision records the authorized operator's externally verified
// historical assignment or attestation of no commitment. Evidence identifies
// the protected report, never an account key or authorization token. Seal,
// exact order records and identities bind the decision to one frozen copy.
// An assignment requires both the historical path and policy revision.
// Invalidation must omit both and cannot override a possible signing effect.
type OrderDecision struct {
	Order          registry.Digest `json:"order"`
	Account        registry.Digest `json:"account"`
	Provisioner    registry.Digest `json:"provisioner"`
	Core           registry.Digest `json:"core"`
	State          registry.Digest `json:"state"`
	Revision       uint64          `json:"revision"`
	Seal           registry.Digest `json:"seal"`
	Action         OrderAction     `json:"action"`
	Path           registry.Path   `json:"path"`
	PolicyRevision uint64          `json:"policyRevision"`
	Evidence       registry.Digest `json:"evidence"`
}

// OrderResolution is indexed by SHA-256 of the original order ID. Account
// and Provisioner are digests of the corresponding stable IDs. Revision is
// the V3 state revision, distinct from the historical policy revision.
// Release applies only to the observed holder of Replaces on this seal.
// The conversion publishes the linkage and disposition together on the
// target. It never changes the frozen source or invokes a finalizer.
type OrderResolution struct {
	OrderDecision
	AccountRecord registry.Digest `json:"accountRecord"`
	Leaf          registry.Digest `json:"leaf"`
	Predecessor   registry.Digest `json:"predecessor"`
	Replaces      string          `json:"replaces,omitempty"`
	Release       bool            `json:"release"`
}

type orderEffect uint8

const (
	noOrderEffect orderEffect = iota
	reservedOrder
	possibleOrderEffect
	publishedOrder
)

type orderRecord struct {
	resolution      OrderResolution
	status          acme.Status
	accountActive   bool
	effect          orderEffect
	ownsReplacement bool
	issuer          registry.Digest
}

type orderInventory struct {
	records []orderRecord
	leaves  map[registry.Digest]int
}

func (i orderInventory) count() int { return len(i.records) }

func (i orderInventory) byLeaf(hash registry.Digest) (order, account, provisioner registry.Digest, ok bool) {
	n, ok := i.leaves[hash]
	if !ok {
		return
	}
	r := i.records[n].resolution
	return r.Order, r.Account, r.Provisioner, true
}

func orderPathValid(p registry.Path) bool {
	return p.Generation != uuid.Nil && p.Version != (registry.Digest{}) && p.Chain != (registry.Digest{})
}

func reconcileOrders(inv orderInventory, seal registry.Digest, frozen bool, decisions []OrderDecision, issued map[registry.Digest]registry.Path) ([]OrderResolution, error) {
	if !frozen || seal == (registry.Digest{}) || len(decisions) > inv.count() {
		return nil, ErrOrderConflict
	}
	remaining := make(map[registry.Digest]OrderDecision, len(decisions))
	for _, d := range decisions {
		if _, exists := remaining[d.Order]; exists || d.Seal != seal || d.Evidence == (registry.Digest{}) {
			return nil, ErrOrderConflict
		}
		remaining[d.Order] = d
	}
	out := make([]OrderResolution, 0, inv.count())
	var uncertain bool
	for _, o := range inv.records {
		r := o.resolution
		r.Seal = seal
		if r.Predecessor != (registry.Digest{}) && !orderPathValid(issued[r.Predecessor]) {
			return nil, ErrOrderConflict
		}
		d, supplied := remaining[r.Order]
		if supplied {
			delete(remaining, r.Order)
			if d.Core != r.Core || d.State != r.State || d.Account != r.Account ||
				d.Provisioner != r.Provisioner || d.Revision != r.Revision {
				return nil, ErrOrderConflict
			}
		}
		switch {
		case o.effect == publishedOrder:
			path := issued[r.Leaf]
			if supplied || !orderPathValid(path) || o.issuer != (registry.Digest{}) && o.issuer != path.Version {
				return nil, ErrOrderConflict
			}
			r.Action, r.Path = OrderIssued, path
		case o.effect == possibleOrderEffect:
			// Preserve both the claim and any predecessor reservation. Even a
			// purported no-effect attestation cannot erase contrary evidence.
			r.Action = OrderSuspended
		case o.status == acme.StatusInvalid && o.effect == noOrderEffect && !o.ownsReplacement:
			if supplied {
				return nil, ErrOrderConflict
			}
			r.Action = OrderInvalid
		case !supplied:
			r.Action = OrderSuspended
		case d.Action == OrderAssigned:
			if !orderPathValid(d.Path) || d.PolicyRevision == 0 || !o.accountActive || o.effect != noOrderEffect ||
				!slices.Contains([]acme.Status{acme.StatusPending, acme.StatusReady}, o.status) {
				return nil, ErrOrderConflict
			}
			r.OrderDecision = d
		case d.Action == OrderInvalidated:
			if d.PolicyRevision != 0 || d.Path != (registry.Path{}) {
				return nil, ErrOrderConflict
			}
			r.OrderDecision = d
			r.Release = o.ownsReplacement
		default:
			return nil, ErrOrderConflict
		}
		uncertain = uncertain || r.Action == OrderSuspended
		out = append(out, r)
	}
	if len(remaining) != 0 {
		return nil, ErrOrderConflict
	}
	if uncertain {
		return out, ErrOrderUncertain
	}
	return out, nil
}
