// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"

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
	if a == nil || family == nil || family.base.Lifecycle != nil {
		return nil, errMTCServices
	}
	gate := &mtcIssuerGate{}
	source := &mtcFamilyOrderSource{runtime: family, authority: a, parent: gate}
	first, err := source.selectIssuer(ctx, "")
	if err != nil {
		return nil, err
	}
	gate.issuer = first.issuer
	gate.issuerDER = first.issuerDER
	gate.validityMonths = first.validityMonths
	gate.issuerExpiry = first.issuerExpiry
	gate.family = source
	return gate, nil
}

func (f *mtcFamilyOrderSource) selectIssuer(ctx context.Context, origin string) (*mtcIssuerGate, error) {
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
	adapter, err := authority.NewACMEMTCIssuerWithCRL(f.authority, opened.Issuer,
		options.ProvisionerID, options.MaxOutstanding, options.GroupPatterns,
		options.LandmarkRetry, options.CACertificateDER)
	if err != nil {
		return nil, err
	}
	return &mtcIssuerGate{
		issuer: adapter, parent: f.parent,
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
