// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
	"github.com/urfave/cli"
)

var errCompositeRenewalStopped = errors.New("composite renewal stopped, inspect the certificate and issuer state before retrying")

func compositeRenewDaemon(ctx *cli.Context, certPath, keyPath string, maxBytes int64, after func() error) error {
	if out := ctx.String("out"); out != "" && out != certPath {
		return errors.New("composite daemon renewal updates its original certificate in place")
	}
	if sameCompositePath(certPath, keyPath) || ctx.String("password-file") == "" {
		return errors.New("composite renewal requires distinct certificate and key paths and a password file")
	}
	expires, err := slhDaemonDuration(ctx, "expires-in")
	if err != nil {
		return err
	}
	period, err := slhDaemonDuration(ctx, "renew-period")
	if err != nil {
		return err
	}
	if expires > 0 && period > 0 {
		return errors.New("--expires-in and --renew-period cannot be combined")
	}
	next := func() (time.Duration, error) {
		chain, profile, signer, password, err := compositeLocalIdentity(ctx, certPath, keyPath)
		if err != nil {
			return 0, err
		}
		defer clear(password)
		leaf, err := x509.ParseCertificate(chain[0])
		if err != nil {
			return 0, err
		}
		if err := utils.PreserveExpectedEKUs(ctx, leaf); err != nil {
			return 0, err
		}
		if err := validateCompositeSignResponse(ctx, profile, signer.PublicKey(), compositeAPIResponse(chain)); err != nil {
			return 0, err
		}
		validity := leaf.NotAfter.Sub(leaf.NotBefore)
		if validity <= 0 || period >= validity || expires >= validity {
			return 0, errors.New("renewal period and expiration window must be shorter than certificate validity")
		}
		return nextRenewDuration(leaf, expires, period), nil
	}
	first, err := next()
	if err != nil {
		return err
	}
	return runSLHDaemon(context.Background(), first, func() (time.Duration, error) {
		// Never repeat a request when signing, installation or reload is uncertain.
		if err := compositeRenewOnce(ctx, certPath, keyPath, maxBytes, after); err != nil {
			return 0, errors.Join(errCompositeRenewalStopped, err)
		}
		wait, err := next()
		if err != nil || wait <= 0 {
			return 0, errors.Join(errCompositeRenewalStopped, err)
		}
		return wait, nil
	})
}

// Validate the current input again while holding the same writer lock as
// rekey. Rename one fully written, synced file in its original directory.
func installCompositeRenewal(original, output string, prior [][]byte, data []byte, maxBytes int64) (result error) {
	if original != output {
		return installIssuedCertificate(output, data)
	}
	unlock, err := lockRekeyPath(output + ".bigfoot-rekey.lock")
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, unlock()) }()
	info, err := os.Lstat(output)
	if err != nil || !info.Mode().IsRegular() {
		return errors.New("renewal requires a regular certificate file")
	}
	current, _, selected, err := compositeInputWithLimit(output, maxBytes)
	if err != nil || !selected || !slices.EqualFunc(prior, current, bytes.Equal) {
		return errors.New("certificate changed during renewal")
	}
	file, err := os.CreateTemp(filepath.Dir(output), ".bigfoot-renew-*")
	if err != nil {
		return err
	}
	defer func() {
		if result != nil {
			result = errors.Join(result, os.Remove(file.Name()))
		}
	}()
	_, writeErr := file.Write(data)
	if err := errors.Join(writeErr, file.Sync(), file.Close()); err != nil {
		return err
	}
	return os.Rename(file.Name(), output)
}
