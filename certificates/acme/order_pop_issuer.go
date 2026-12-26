// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package acme

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"math/big"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
)

type issuerPoPAuthority interface {
	UsesIssuerRuntime() bool
	PrepareACMEIssuer(context.Context, authority.ACMEOrderBinding, []byte) (*authority.PreparedACMEIssuer, error)
}

func (o *Order) checkPoPIssuer(auth KEMCertificateAuthority) error {
	if o == nil {
		return popOrderNotReady()
	}
	if o.Assignment == nil {
		return o.CheckSingleIssuerFinalization(auth)
	}
	signer, ok := auth.(issuerPoPAuthority)
	if !ok || !signer.UsesIssuerRuntime() || !o.Assignment.Valid() || o.MTC != nil {
		return popOrderNotReady()
	}
	return nil
}

func (o *Order) signPoP(ctx context.Context, db DB, auth KEMCertificateAuthority, prov Provisioner,
	subject *mlkem.PublicKey, leaf *x509.Certificate, opts provisioner.SignOptions,
	reserve func(context.Context) error, beforeStore func(context.Context, []*x509.Certificate) error,
	extra ...provisioner.SignOption,
) ([]*x509.Certificate, error) {
	if o.Assignment == nil {
		return auth.SignKEMWithContext(ctx, subject, leaf, opts, reserve, beforeStore, extra...)
	}
	signer, ok := auth.(issuerPoPAuthority)
	if !ok || !signer.UsesIssuerRuntime() {
		return nil, popOrderNotReady()
	}
	binding := authority.ACMEOrderBinding{Assignment: *o.Assignment, OrderID: o.ID, AccountID: o.AccountID,
		ProvisionerID: o.ProvisionerID, InitialPolicyDigest: sha256.Sum256(o.InitialPolicyJSON)}
	prepared, err := signer.PrepareACMEIssuer(ctx, binding, o.InitialPolicyJSON)
	if err != nil {
		return nil, WrapError(ErrorOrderNotReadyType, err, "bound PoP issuer is unavailable")
	}
	// KEM's 128-bit interval stays outside the signed-CSR journal's range.
	upper := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, upper.Sub(upper, big.NewInt(1)))
	if err != nil {
		return nil, err
	}
	serial.Add(serial, big.NewInt(1))
	cb := authority.ACMEKEMSignCallbacks{Serial: serial.String(), BeforeSign: reserve, AfterSign: beforeStore}
	check := func(store *registry.Store, _ *x509.Certificate, grant registry.Authorization) (registry.Authorization, error) {
		return o.ClassifyFinalization(ctx, db, prov, store, grant, nil)
	}
	return prepared.SignKEM(ctx, o.PoP.SubjectSPKI, leaf, opts, cb, check, extra...)
}

// BoundPoPResultAuthority exposes only observation and exact-result storage;
// no signing operation is reachable through this recovery contract.
type BoundPoPResultAuthority interface {
	ObserveACMEKEMResult(context.Context, authority.ACMEOrderBinding, []byte, casapi.KEMIssuanceDecision) (*authority.ObservedACMEResult, error)
	ConfirmACMEKEMStored(context.Context, authority.ACMEOrderBinding, []byte, casapi.KEMIssuanceDecision, *authority.ObservedACMEResult) error
}
type boundPoPRecoveryStore interface {
	RecoverBoundPoPOrder(context.Context, string, string, string, BoundPoPResultAuthority) (*Order, error)
}

func (o *Order) reconcileBoundPoP(ctx context.Context, db DB, auth CertificateAuthority, p Provisioner) error {
	if ctx == nil || o == nil || o.Assignment == nil || o.PoP == nil ||
		p == nil || p.GetID() != o.ProvisionerID {
		return popOrderNotReady()
	}
	store, ok := db.(boundPoPRecoveryStore)
	observer, available := auth.(BoundPoPResultAuthority)
	if !ok || !available {
		return NewErrorISE("bound PoP recovery is unavailable")
	}
	result, err := store.RecoverBoundPoPOrder(ctx, o.AccountID, o.ProvisionerID, o.ID, observer)
	if errors.Is(err, registry.ErrUncertain) || errors.Is(err, ErrPoPFinalizerActive) {
		return nil
	}
	if errors.Is(err, authority.ErrACMEResultWithheld) {
		return WrapError(ErrorOrderNotReadyType, err, "bound PoP result delivery is withheld")
	}
	if errors.Is(err, ErrPoPResultLate) {
		return WrapError(ErrorOrderNotReadyType, err, "PoP result cannot be published after its deadline")
	}
	if err != nil {
		return WrapErrorISE(err, "bound PoP result observation failed")
	}
	*o = *result
	return nil
}

// ErrPoPResultLate means the exact signed result was durably retained, but its
// verified observation did not precede the order deadline. It grants no retry.
var ErrPoPResultLate = errors.New("PoP result completed after order expiry")

// ErrPoPFinalizerActive means this process still owns a live finalization.
// A concurrent observer waits without diagnosing a lost or uncertain effect.
var ErrPoPFinalizerActive = errors.New("PoP finalizer is active")
