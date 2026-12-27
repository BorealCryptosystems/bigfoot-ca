// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package cautils

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"time"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

// PublicationCheck keeps the authenticated, immutable target selected before
// the mutation. A nil check means no publication check was requested.
type PublicationCheck struct {
	target  *composite.RevocationTarget
	observe func(context.Context) (*composite.Publication, error)
}

// ReadRevocationTarget opens bounded public PEM files, leaf first.
func ReadRevocationTarget(file, trust string) (*composite.RevocationTarget, error) {
	chain, err := readKEMCertificateBundle(file)
	if err != nil {
		return nil, errors.New("invalid target certificate chain")
	}
	roots, err := readKEMCertificateBundle(trust)
	if err != nil {
		return nil, errors.New("invalid revocation trust anchors")
	}
	target, err := composite.VerifyRevocationTarget(chain, roots, time.Now())
	if err != nil {
		return nil, errors.New("unverified revocation target")
	}
	return target, nil
}

// PreparePublication verifies the target before a native revoke. An OTT or
// delegated credential can identify a different certificate from the target.
func PreparePublication(ctx *cli.Context, certificate, serial string) (*PublicationCheck, error) {
	path := ctx.String("target-chain")
	if !ctx.Bool("check-crl") {
		if path != "" || ctx.IsSet("crl-url") {
			return nil, errors.New("--target-chain and --crl-url require --check-crl")
		}
		return nil, nil
	}
	if path == "" {
		path = certificate
	}
	if path == "" || ctx.String("ca-root") == "" {
		return nil, errors.New("--check-crl requires --cert or --target-chain, and --ca-root")
	}
	target, err := ReadRevocationTarget(path, ctx.String("ca-root"))
	if err != nil {
		return nil, err
	}
	if serial != "" {
		number, ok := new(big.Int).SetString(serial, 0)
		if !ok || number.String() != target.Serial() {
			return nil, errors.New("revocation serial differs from --check-crl target")
		}
	}
	return preparePublication(ctx, target)
}

func preparePublication(ctx *cli.Context, target *composite.RevocationTarget) (*PublicationCheck, error) {
	if !ctx.Bool("check-crl") {
		if ctx.IsSet("crl-url") {
			return nil, errors.New("--crl-url requires --check-crl")
		}
		return nil, nil
	}
	if ctx.IsSet("crl-url") {
		if ctx.Bool("offline") {
			return nil, errors.New("--check-crl requires online mode")
		}
		client, err := NewCRLPublicationClient(ctx.String("crl-url"), ctx.String("root"), target)
		if err != nil {
			return nil, err
		}
		return &PublicationCheck{
			target: target,
			observe: func(request context.Context) (*composite.Publication, error) {
				defer client.CloseIdleConnections()
				return client.CheckCRLPublicationWithContext(request, target, nil)
			},
		}, nil
	}
	endpoint := ctx.String("ca-url")
	u, err := url.Parse(endpoint)
	if ctx.Bool("offline") || !ctx.IsSet("ca-url") || ctx.String("root") == "" || err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, errors.New("--check-crl requires online mode, explicit --ca-url and --root")
	}
	client, err := NewOnlineClient(ctx, endpoint, ca.WithRootFile(ctx.String("root")))
	if err != nil {
		return nil, err
	}
	return &PublicationCheck{
		target: target,
		observe: func(request context.Context) (*composite.Publication, error) {
			defer client.CloseIdleConnections()
			raw, err := client.CRLWithContext(request)
			if err != nil {
				return nil, err
			}
			return target.CheckPublication(raw, time.Now(), nil)
		},
	}, nil
}

func (p *PublicationCheck) Matches(serial string) bool {
	return p == nil || p.target.Serial() == serial
}

// Report runs only after an authenticated recording response. A missing or
// invalid list is never treated as proof of successful publication.
func (p *PublicationCheck) Report(ctx *cli.Context, serial string) error {
	status := "unknown"
	var observationErr error
	if p != nil && p.Matches(serial) {
		request, stop := AdminCommandContext()
		defer stop()
		result, err := p.observe(request)
		observationErr = err
		if err == nil {
			status = "serial absent from current CRL"
			if result.Present {
				status = "serial present"
			}
		}
	}
	if _, err := fmt.Fprintf(ctx.App.Writer, "Revocation recorded for serial %s. CRL publication: %s.\n", serial, status); err != nil {
		return errors.New("revocation recorded but output failed; CRL publication unknown")
	}
	if p != nil && status != "serial present" {
		return errors.Join(errors.New("revocation recorded but CRL publication unconfirmed; do not resubmit"), observationErr)
	}
	return nil
}
