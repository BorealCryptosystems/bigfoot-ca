// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/ui"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils/cautils"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
	"github.com/urfave/cli"
)

func issueACMESLHCertificate(ctx *cli.Context, provisioner string) error {
	if ctx.NArg() != 3 || ctx.Bool("offline") || ctx.Bool("no-password") ||
		ctx.String("token") != "" || ctx.String("kms") != "" || ctx.String("attestation-uri") != "" ||
		ctx.IsSet("crv") || ctx.IsSet("curve") || ctx.IsSet("size") || ctx.IsSet("set") || ctx.IsSet("set-file") ||
		(ctx.String("acme") == "" && provisioner == "") {
		return errors.New("SLH ACME requires an online directory and an encrypted local subject key without token, KMS, attestation or template options")
	}
	if _, err := cautils.SignedACMEOrderFile(ctx); err != nil {
		return err
	}
	certPath, keyPath := ctx.Args().Get(1), ctx.Args().Get(2)
	passwordPath := ctx.String("password-file")
	if passwordPath == "" || keyPath == "" || certPath == "" || slhLifecycleKMSURI(keyPath) ||
		slhLifecyclePathsAlias(certPath, keyPath) || slhLifecyclePathsAlias(passwordPath, keyPath) ||
		slhLifecyclePathsAlias(passwordPath, certPath) {
		return errors.New("SLH ACME requires distinct certificate, key and --password-file paths")
	}
	for _, path := range []string{certPath, keyPath} {
		if _, err := os.Lstat(path); err == nil {
			return fmt.Errorf("SLH ACME requires new output paths: %w", os.ErrExist)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if err := selectSLHServiceRoot(ctx); err != nil {
		return err
	}
	maxBytes, err := utils.SLHMaxBytes(ctx)
	if err != nil {
		return err
	}
	serviceRoots, err := slhReadLimited(ctx.String("root"), maxBytes)
	if err != nil {
		return err
	}
	if !x509.NewCertPool().AppendCertsFromPEM(serviceRoots) {
		return errors.New("invalid ACME HTTPS root bundle")
	}
	root, err := signingAnchor(ctx, maxBytes, utils.SLHDERLimits(maxBytes), time.Now())
	if err != nil {
		return err
	}
	password, err := slhReadPassword(passwordPath, maxBytes)
	if err != nil {
		return err
	}
	defer clear(password)
	if len(password) == 0 {
		return errors.New("empty SLH ACME key password")
	}
	profile, err := slhSubjectProfile(ctx.String("kty"))
	if err != nil {
		return err
	}
	key, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		return err
	}
	encrypted, err := pemutil.Serialize(key, pemutil.WithPassword(password))
	if err != nil || encrypted.Type != "ENCRYPTED PRIVATE KEY" {
		return errors.New("SLH ACME key encryption failed")
	}
	encoded := pem.EncodeToMemory(encrypted)
	defer clear(encoded)
	if err := writeSLHACMEOutput(keyPath, encoded); err != nil {
		return err
	}
	ui.PrintSelected("Private Key", keyPath)
	chain, err := cautils.ACMESLHCertificate(ctx, provisioner, key, serviceRoots, maxBytes)
	if err != nil {
		return err
	}
	if err := validateACMEPath(ctx, root, chain, utils.SLHDERLimits(maxBytes)); err != nil {
		return err
	}
	var bundle bytes.Buffer
	for _, der := range chain {
		if err := pem.Encode(&bundle, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
			return err
		}
	}
	if err := installIssuedCertificate(certPath, bundle.Bytes()); err != nil {
		return err
	}
	ui.PrintSelected("Certificate", certPath)
	return nil
}

func writeSLHACMEOutput(path string, data []byte) error {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, writeErr := file.Write(data)
	return errors.Join(writeErr, file.Sync(), file.Close())
}
