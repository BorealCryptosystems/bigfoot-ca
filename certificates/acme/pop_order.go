// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package acme

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
)

// MaxPoPIdentifiers bounds one PoP transaction's authorization and challenge
// records. The PoP identifier itself counts toward this limit.
const MaxPoPIdentifiers = 128

// PoPOrderBinding fixes the exact KEM subject key and the newOrder
// payload for one ACME PoP issuance. Neither value is an authorization on
// its own: the account, challenge, and identifier authorizations are required.
type PoPOrderBinding struct {
	AccountKeyID         string            `json:"accountKeyID"`
	AccountKeyGeneration uint64            `json:"accountKeyGeneration"`
	SubjectSPKI          []byte            `json:"subjectSPKI"`
	Profile              mlkem.Profile     `json:"profile"`
	ProvisionerName      string            `json:"provisionerName"`
	OrderPayload         [sha256.Size]byte `json:"orderPayload"`
}

// Valid verifies that the stored profile agrees with the exact SPKI.
func (b *PoPOrderBinding) Valid() bool {
	if b == nil || b.OrderPayload == [sha256.Size]byte{} ||
		b.ProvisionerName == "" {
		return false
	}
	if len(b.AccountKeyID) != base64.RawURLEncoding.EncodedLen(sha256.Size) {
		return false
	}
	if fingerprint, err := base64.RawURLEncoding.Strict().DecodeString(b.AccountKeyID); err != nil || len(fingerprint) != sha256.Size {
		return false
	}
	key, err := mlkem.ParseSPKI(b.SubjectSPKI)
	return err == nil && key.Profile() == b.Profile
}

// PoPOrderStore is an optional ACME storage capability. The implementation
// must atomically persist the order, its PoP authorization and challenge,
// and the active verifier. Stores without that guarantee cannot issue ML-KEM.
type PoPOrderStore interface {
	CreatePoPOrder(ctx context.Context, order *Order,
		authorizations []*Authorization, verifier [sha256.Size]byte) error
	VerifyPoPChallenge(ctx context.Context, authenticated *Account, authorizationID,
		challengeID string, proof []byte) (*Challenge, error)
	BeginPoPFinalizer(ctx context.Context, orderID string) (string, error)
	EndPoPFinalizer(orderID, token string)
	ReservePoPOrder(ctx context.Context, accountID, provisionerID,
		orderID, token string) (*Order, error)
	ClaimPoPSigning(ctx context.Context, accountID, provisionerID,
		orderID, token string) error
	StageSignedPoPOrder(ctx context.Context, accountID, provisionerID,
		orderID, token string, chain []*x509.Certificate) error
	StageStoredPoPOrder(ctx context.Context, accountID, provisionerID,
		orderID, token string, chain []*x509.Certificate) error
	AbortPoPOrder(ctx context.Context, accountID, provisionerID,
		orderID, token string) error
	PublishPoPCertificate(ctx context.Context, accountID, provisionerID,
		orderID, token string, certificate *Certificate) (*Order, error)
	RefreshPoPOrder(ctx context.Context, accountID, provisionerID,
		orderID string) (*Order, error)
	ReconcilePoP(ctx context.Context, now time.Time) error
}
