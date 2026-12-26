// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
)

const (
	maxOrderV3CoreBytes   = 4 << 20
	maxOrderV3StateBytes  = 4 << 10
	maxOrderV3DetailBytes = 4 << 20
)

// The core contains only properties fixed at creation. Its digest binds the
// mutable state to the exact bytes that were stored, not to a re-encoding.
type orderCoreV3 struct {
	Version            int                   `json:"version"`
	ID                 string                `json:"id"`
	AccountID          string                `json:"accountID"`
	ProvisionerID      string                `json:"provisionerID"`
	Identifiers        []acme.Identifier     `json:"identifiers"`
	AuthorizationIDs   []string              `json:"authorizationIDs"`
	CreatedAt          time.Time             `json:"createdAt"`
	ExpiresAt          time.Time             `json:"expiresAt"`
	NotBefore          time.Time             `json:"notBefore"`
	NotAfter           time.Time             `json:"notAfter"`
	Replaces           string                `json:"replaces,omitempty"`
	ReplacementOverlap bool                  `json:"replacementOverlap,omitempty"`
	Profile            string                `json:"profile,omitempty"`
	PoP                *acme.PoPOrderBinding `json:"pop,omitempty"`
	Assignment         *registry.Assignment  `json:"assignment,omitempty"`
	InitialPolicyJSON  []byte                `json:"initialPolicy,omitempty"`
}

// Detail hashes are optional pointers: a zero hash is never an absence
// sentinel. TerminalAt and RetainUntil are separate from certificate state.
type orderStateV3 struct {
	Version       int                   `json:"version"`
	Revision      uint64                `json:"revision"`
	CoreHash      [sha256.Size]byte     `json:"coreHash"`
	Status        acme.Status           `json:"status"`
	CertificateID string                `json:"certificate,omitempty"`
	MTC           *acme.MTCOrderBinding `json:"mtc,omitempty"`
	LifecycleHash *[sha256.Size]byte    `json:"lifecycleHash,omitempty"`
	ProblemHash   *[sha256.Size]byte    `json:"problemHash,omitempty"`
	TerminalAt    *time.Time            `json:"terminalAt,omitempty"`
	RetainUntil   *time.Time            `json:"retainUntil,omitempty"`
}

type orderLifecycleV3 struct {
	Version       int                       `json:"version"`
	OrderID       string                    `json:"orderID"`
	AccountID     string                    `json:"accountID"`
	ProvisionerID string                    `json:"provisionerID"`
	Binding       *acme.MTCLifecycleBinding `json:"binding"`
}

type orderProblemV3 struct {
	Version       int         `json:"version"`
	OrderID       string      `json:"orderID"`
	AccountID     string      `json:"accountID"`
	ProvisionerID string      `json:"provisionerID"`
	Problem       *acme.Error `json:"problem"`
}

type encodedOrderV3 struct {
	core      []byte
	state     []byte
	lifecycle []byte
	problem   []byte
	stateData orderStateV3
}

func canonicalOrderJSON(data []byte, target any, max int) error {
	if len(data) == 0 || len(data) > max ||
		json.Unmarshal(data, target) != nil {
		return errors.New("invalid ACME order record")
	}
	encoded, err := json.Marshal(target)
	if err != nil || !bytes.Equal(encoded, data) {
		return errors.New("noncanonical ACME order record")
	}
	return nil
}

func marshalOrderJSON(value any, max int) ([]byte, error) {
	encoded, err := json.Marshal(value)
	if err != nil || len(encoded) == 0 || len(encoded) > max {
		return nil, errors.New("ACME order record exceeds its bound")
	}
	return encoded, nil
}

func validOrderV3Status(status acme.Status) bool {
	switch status {
	case acme.StatusPending, acme.StatusReady, acme.StatusProcessing,
		acme.StatusValid, acme.StatusInvalid:
		return true
	default:
		return false
	}
}

func orderV3Core(order *dbOrder) orderCoreV3 {
	return orderCoreV3{
		Version:            3,
		ID:                 order.ID,
		AccountID:          order.AccountID,
		ProvisionerID:      order.ProvisionerID,
		Identifiers:        order.Identifiers,
		AuthorizationIDs:   order.AuthorizationIDs,
		CreatedAt:          order.CreatedAt,
		ExpiresAt:          order.ExpiresAt,
		NotBefore:          order.NotBefore,
		NotAfter:           order.NotAfter,
		ReplacementOverlap: order.ReplacementOverlap,
		Replaces:           order.Replaces,
		Profile:            order.Profile,
		PoP:                order.PoP,
		Assignment:         order.Assignment,
		InitialPolicyJSON:  append([]byte(nil), order.InitialPolicyJSON...),
	}
}

func validOrderV3State(core orderCoreV3, state orderStateV3) bool {
	if core.Assignment != nil {
		if _, err := provisioner.ParseACMEOrderPolicy(core.InitialPolicyJSON); err != nil {
			return false
		}
	}
	if core.Assignment == nil && len(core.InitialPolicyJSON) != 0 ||
		len(core.InitialPolicyJSON) > provisioner.MaxACMEOrderPolicyBytes ||
		core.ReplacementOverlap && core.Replaces == "" ||
		state.Version != 3 || state.Revision == 0 ||
		!validOrderV3Status(state.Status) ||
		len(state.CertificateID) > maxAccountOrderIDBytes+4 ||
		(state.CertificateID != "" && !validAccountOrderID(state.CertificateID) &&
			!validMTCCertificateID(state.CertificateID)) {
		return false
	}
	if core.Assignment != nil && (!core.Assignment.Valid() || core.Profile != "" || state.MTC != nil) ||
		state.MTC != nil && !state.MTC.Valid() ||
		core.PoP != nil && state.MTC != nil ||
		state.LifecycleHash != nil && state.MTC == nil ||
		state.Status == acme.StatusProcessing && state.CertificateID != "" ||
		state.Status == acme.StatusValid && state.CertificateID == "" ||
		state.Status != acme.StatusValid && state.CertificateID != "" {
		return false
	}
	terminal := state.Status == acme.StatusValid ||
		state.Status == acme.StatusInvalid
	if terminal && (state.TerminalAt == nil || state.RetainUntil == nil) ||
		!terminal && (state.TerminalAt != nil || state.RetainUntil != nil) {
		return false
	}
	if terminal && (state.TerminalAt.IsZero() || state.RetainUntil.IsZero() ||
		state.RetainUntil.Before(*state.TerminalAt)) {
		return false
	}
	if core.ID == "" || core.AccountID == "" ||
		state.Status == acme.StatusReady && state.MTC != nil ||
		state.Status == acme.StatusPending && state.MTC != nil {
		return false
	}
	return true
}

func validMTCCertificateID(id string) bool {
	return len(id) > 4 && len(id) <= maxAccountOrderIDBytes+4 &&
		bytes.HasPrefix([]byte(id), []byte("mtc-")) &&
		validAccountOrderID(id[4:])
}

func orderV3DetailKey(orderID string, digest [sha256.Size]byte) ([]byte, error) {
	if !validAccountOrderID(orderID) {
		return nil, errors.New("invalid ACME order detail identity")
	}
	key := make([]byte, 0, len(orderID)+1+hex.EncodedLen(len(digest)))
	key = append(key, orderID...)
	key = append(key, '|')
	key = hex.AppendEncode(key, digest[:])
	return key, nil
}

func encodeOrderV3(order *dbOrder, revision uint64,
	terminalAt, retainUntil *time.Time,
) (encodedOrderV3, error) {
	if order == nil || !validAccountOrderID(order.ID) ||
		!validAccountOrderID(order.AccountID) ||
		!validAccountOrderProvisionerID(order.ProvisionerID) ||
		order.CreatedAt.IsZero() || order.ExpiresAt.IsZero() ||
		!order.CreatedAt.Before(order.ExpiresAt) || revision == 0 {
		return encodedOrderV3{}, errors.New("invalid ACME order identity")
	}
	core := orderV3Core(order)
	if len(core.Identifiers) == 0 ||
		len(core.Identifiers) > acme.MaxOrderIdentifiers ||
		len(core.AuthorizationIDs) > acme.MaxOrderIdentifiers {
		return encodedOrderV3{}, errors.New("ACME order identifiers exceed their bound")
	}
	if core.PoP != nil && (!core.PoP.Valid() || core.Profile != "") ||
		!acme.ValidOrderProfile(core.Profile) ||
		order.MTCLifecycle != nil &&
			(order.MTC == nil || !order.MTCLifecycle.Valid() ||
				order.MTCLifecycle.CSRHash != order.MTC.CSRHash) ||
		order.Error != nil && order.Error.Type == "" {
		return encodedOrderV3{}, errors.New("invalid ACME order binding or problem")
	}
	seenAuthorizations := make(map[string]struct{}, len(core.AuthorizationIDs))
	for _, authorizationID := range core.AuthorizationIDs {
		if !validAccountOrderID(authorizationID) {
			return encodedOrderV3{}, errors.New("invalid ACME authorization ID")
		}
		if _, duplicate := seenAuthorizations[authorizationID]; duplicate {
			return encodedOrderV3{}, errors.New("duplicate ACME authorization ID")
		}
		seenAuthorizations[authorizationID] = struct{}{}
	}
	coreRaw, err := marshalOrderJSON(core, maxOrderV3CoreBytes)
	if err != nil {
		return encodedOrderV3{}, err
	}
	state := orderStateV3{
		Version:       3,
		Revision:      revision,
		CoreHash:      sha256.Sum256(coreRaw),
		Status:        order.Status,
		CertificateID: order.CertificateID,
		MTC:           order.MTC,
		TerminalAt:    terminalAt,
		RetainUntil:   retainUntil,
	}
	var lifecycleRaw, problemRaw []byte
	if order.MTCLifecycle != nil {
		lifecycleRaw, err = marshalOrderJSON(orderLifecycleV3{
			Version: 3, OrderID: order.ID, AccountID: order.AccountID,
			ProvisionerID: order.ProvisionerID, Binding: order.MTCLifecycle,
		}, maxOrderV3DetailBytes)
		if err != nil {
			return encodedOrderV3{}, err
		}
		digest := sha256.Sum256(lifecycleRaw)
		state.LifecycleHash = &digest
	}
	if order.Error != nil {
		problemRaw, err = marshalOrderJSON(orderProblemV3{
			Version: 3, OrderID: order.ID, AccountID: order.AccountID,
			ProvisionerID: order.ProvisionerID, Problem: order.Error,
		}, maxOrderV3DetailBytes)
		if err != nil {
			return encodedOrderV3{}, err
		}
		digest := sha256.Sum256(problemRaw)
		state.ProblemHash = &digest
	}
	if !validOrderV3State(core, state) {
		return encodedOrderV3{}, errors.New("invalid ACME order state")
	}
	stateRaw, err := marshalOrderJSON(state, maxOrderV3StateBytes)
	if err != nil {
		return encodedOrderV3{}, err
	}
	return encodedOrderV3{
		core: coreRaw, state: stateRaw, lifecycle: lifecycleRaw,
		problem: problemRaw, stateData: state,
	}, nil
}
