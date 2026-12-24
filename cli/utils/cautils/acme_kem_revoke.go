// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package cautils

import (
	"errors"
	"time"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
)

// KEMRevokeCertificate retains the typed KEM entry point. Its subject key
// cannot sign a revocation JWS.
func KEMRevokeCertificate(ctx *cli.Context, certPath, expectedSerial string, reasonCode int) error {
	return revokeWithACMEAccount(ctx, certPath, expectedSerial, reasonCode, true)
}

// RevokeWithACMEAccount authenticates using the selected encrypted account,
// including when the issuer is retired and account access is closed.
func RevokeWithACMEAccount(ctx *cli.Context, certPath, expectedSerial string, reasonCode int) error {
	return revokeWithACMEAccount(ctx, certPath, expectedSerial, reasonCode, false)
}

func revokeWithACMEAccount(ctx *cli.Context, certPath, expectedSerial string, reasonCode int, requireKEM bool) error {
	if ctx == nil || ctx.Bool("offline") || ctx.String("token") != "" || ctx.String("key") != "" || ctx.String("acme") == "" || ctx.String("acme-account-file") == "" || ctx.String("target-chain") != "" {
		return errors.New("ACME revocation requires its account, certificate and online directory")
	}
	chain, err := readKEMCertificateBundle(certPath)
	if err != nil {
		return err
	}
	leaf := chain[0]
	if _, err := mlkem.ParseSPKI(leaf.RawSubjectPublicKeyInfo); requireKEM && err != nil {
		return errors.New("revocation certificate does not contain an ML-KEM subject key")
	}
	if expectedSerial != "" && expectedSerial != leaf.SerialNumber.String() {
		return errors.New("ACME revocation serial differs from the certificate")
	}
	roots, err := readKEMCertificateBundle(ctx.String("ca-root"))
	if err != nil {
		return errors.New("supply the ACME issuer trust anchor in --ca-root")
	}
	target, err := composite.VerifyRevocationTarget(chain, roots, time.Now())
	if err != nil {
		return errors.New("unverified ACME revocation target, supply its issuer chain and --ca-root")
	}
	publication, err := preparePublication(ctx, target)
	if err != nil {
		return err
	}
	endpoint := ctx.String("acme")
	var options []ca.ClientOption
	if root := ctx.String("root"); root != "" {
		options = append(options, ca.WithRootFile(root))
	}
	options, err = TransportOptions(ctx, endpoint, options...)
	if err != nil {
		return err
	}
	password, err := kemAccountPassword(ctx.String("acme-account-password-file"), false)
	if err != nil {
		return err
	}
	defer clear(password[:cap(password)])
	credential, err := readKEMAccountCredential(ctx.String("acme-account-file"), endpoint, password)
	if err != nil {
		return err
	}
	operation, stop := CommandContext()
	defer stop()
	if err := ca.RevokeACMEWithSavedAccount(operation, endpoint, credential.AccountURL, credential.Key, leaf, &reasonCode, options...); err != nil {
		return err
	}
	return publication.Report(ctx, target.Serial())
}
