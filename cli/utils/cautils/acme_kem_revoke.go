// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package cautils

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"time"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
)

// KEMRevokeCertificate uses the issuing ACME account to revoke an ML-KEM
// certificate. Its KEM subject key cannot sign an ACME revocation JWS.
func KEMRevokeCertificate(ctx *cli.Context, certPath, expectedSerial string,
	reasonCode int,
) error {
	if ctx == nil || ctx.Bool("offline") || ctx.String("token") != "" ||
		ctx.String("key") != "" || ctx.String("acme") == "" ||
		ctx.String("acme-account-file") == "" {
		return errors.New("ML-KEM revocation requires its ACME account, certificate and online directory")
	}
	chain, err := readKEMCertificateBundle(certPath)
	if err != nil {
		return err
	}
	leaf := chain[0]
	if _, err := mlkem.ParseSPKI(leaf.RawSubjectPublicKeyInfo); err != nil {
		return errors.New("revocation certificate does not contain an ML-KEM subject key")
	}
	if expectedSerial != "" && expectedSerial != leaf.SerialNumber.String() {
		return errors.New("ML-KEM revocation serial differs from the certificate")
	}
	var publication *ca.Client
	roots, err := readKEMCertificateBundle(ctx.String("ca-root"))
	if err != nil || composite.VerifyKEMRevocationTarget(chain, roots, time.Now()) != nil {
		return errors.New("unverified KEM revocation target, supply its issuer chain and --ca-root")
	}
	if ctx.Bool("check-crl") {
		u, parseErr := url.Parse(ctx.String("ca-url"))
		if !ctx.IsSet("ca-url") || ctx.String("root") == "" || parseErr != nil ||
			u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
			(u.Path != "" && u.Path != "/") || u.RawPath != "" || u.RawQuery != "" ||
			u.ForceQuery || u.Fragment != "" {
			return errors.New("--check-crl requires explicit --ca-url and --root")
		}
		publication, err = ca.NewClient(ctx.String("ca-url"), ca.WithRootFile(ctx.String("root")))
		if err != nil {
			return err
		}
	}
	var options []ca.ClientOption
	if root := ctx.String("root"); root != "" {
		options = append(options, ca.WithRootFile(root))
	}
	client, err := OpenKEMACMEAccount(ctx.String("acme"),
		ctx.String("acme-account-file"),
		ctx.String("acme-account-password-file"), options...)
	if err != nil {
		return fmt.Errorf("open ML-KEM ACME account: %w", err)
	}
	if err := client.RevokeCertificate(leaf, &reasonCode); err != nil {
		return err
	}
	status := "unknown"
	if publication != nil {
		if raw, err := publication.CRLWithContext(context.Background()); err == nil {
			result, err := composite.KEMRevocationPublicationStatus(chain, roots, time.Now(), raw)
			if err == nil && result == composite.RevocationRevoked {
				status = "serial present"
			}
			if err == nil && result == composite.RevocationGood {
				status = "serial absent from current CRL"
			}
		}
	}
	if _, err := fmt.Fprintf(ctx.App.Writer, "Revocation recorded for serial %s. CRL publication: %s.\n", leaf.SerialNumber, status); err != nil {
		return err
	}
	if publication != nil && status != "serial present" {
		return errors.New("revocation recorded but CRL publication unconfirmed")
	}
	return nil
}
