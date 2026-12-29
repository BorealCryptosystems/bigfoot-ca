// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	mtcruntime "github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/runtime"
)

type mtcFamilyOrderSource struct {
	runtime   *mtcFamilyRuntime
	authority *authority.Authority
	parent    *mtcIssuerGate
}

// The owner activates and stops the returned gate. Selection creates only
// borrowed wrappers, no worker, connection or store. Lifecycle validation
// requires a separately bound per-journal validator; it is never inferred
// from the issuer's historical mirror or a retained certificate alone.
func newMTCFamilyOrderGate(ctx context.Context, a *authority.Authority,
	family *mtcFamilyRuntime,
) (*mtcIssuerGate, error) {
	if a == nil || family == nil || family.base.Lifecycle != nil && family.lifecycle == nil {
		return nil, errMTCServices
	}
	gate := &mtcIssuerGate{}
	source := &mtcFamilyOrderSource{runtime: family, authority: a, parent: gate}
	first, err := source.selectIssuer(ctx, "")
	if err != nil {
		return nil, err
	}
	gate.issuer = first.issuer
	gate.validator = first.validator
	gate.issuerDER = first.issuerDER
	gate.validityMonths = first.validityMonths
	gate.issuerExpiry = first.issuerExpiry
	gate.family = source
	return gate, nil
}

func (f *mtcFamilyOrderSource) selectIssuer(ctx context.Context, origin string) (result *mtcIssuerGate, resultErr error) {
	var opened *mtcruntime.JournalRuntime
	var options mtcOptions
	var err error
	if origin == "" {
		opened, options, err = f.runtime.current(ctx)
	} else {
		opened, options, err = f.runtime.forOrigin(ctx, origin)
	}
	if err != nil {
		return nil, err
	}
	// An unsuccessful selection releases its borrowed wrappers. On success,
	// the issuer keeps those references until the parent gate drains. The local
	// family wrappers own no handles: their Close methods are intentionally empty;
	// the family owner alone closes both stores when the service stops.
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, opened.Close())
		}
	}()
	adapter, err := authority.NewACMEMTCIssuerWithCRL(f.authority, opened.Issuer,
		options.ProvisionerID, options.MaxOutstanding, options.GroupPatterns,
		options.LandmarkRetry, options.CACertificateDER)
	if err != nil {
		return nil, err
	}
	validator, err := f.runtime.lifecycleForLog(options.Runtime.Trust.LogNumber)
	if err != nil {
		return nil, err
	}
	return &mtcIssuerGate{
		issuer: adapter, parent: f.parent, validator: validator,
		issuerDER:      bytes.Clone(options.CACertificateDER),
		validityMonths: options.CertificateValidityMonths,
		issuerExpiry:   options.IssuerExpiry,
	}, nil
}

func (g *mtcIssuerGate) SelectMTCIssuer(ctx context.Context, origin *string) (acme.MTCOrderIssuer, error) {
	if g == nil || ctx == nil {
		return nil, errMTCServices
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if g.parent != nil {
		if origin == nil || *origin == g.Origin() {
			return g, nil
		}
		return g.parent.SelectMTCIssuer(ctx, origin)
	}
	if g.family != nil {
		if origin == nil {
			return g.family.selectIssuer(ctx, "")
		}
		if *origin == "" {
			return nil, errMTCServices
		}
		return g.family.selectIssuer(ctx, *origin)
	}
	if origin == nil || *origin == "" || *origin == g.Origin() {
		return g, nil
	}
	return nil, errMTCServices
}

// Each selected log borrows the same trust store. The current operational
// mirror is checked against the active policy; historical mirror signatures
// never silently restore trust after a policy change.
func (f *mtcFamilyRuntime) lifecycleForLog(number uint16) (mtcLifecycleValidator, error) {
	switch validator := f.lifecycle.(type) {
	case nil:
		return nil, nil
	case *mtcGenerationLifecycleValidator:
		bound := *validator
		bound.trust = f.base.Runtime.Trust
		bound.trust.LogNumber = number
		return &bound, nil
	case *mtcUnavailableLifecycleValidator:
		bound := *validator
		bound.trust = f.base.Runtime.Trust
		bound.trust.LogNumber = number
		return &bound, nil
	default:
		return nil, errMTCServices
	}
}
