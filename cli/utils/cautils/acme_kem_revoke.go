// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package cautils

import (
	"errors"
	"fmt"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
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
	return client.RevokeCertificate(leaf, &reasonCode)
}
