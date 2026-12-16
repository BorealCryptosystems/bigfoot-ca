// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"crypto"
	"encoding/pem"
	"errors"
	"os"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/cli/internal/cryptoutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func slhExistingRekeySigner(ctx *cli.Context, path string,
	maxBytes int64, oldKeyUsesKMS bool,
) (crypto.Signer, error) {
	keyIsKMS := slhLifecycleKMSURI(path)
	if ctx.String("kms") != "" && !keyIsKMS && !oldKeyUsesKMS {
		return nil, errors.New("--kms cannot select a local SLH rekey key")
	}
	if keyIsKMS {
		return cryptoutil.CreateSigner(ctx.String("kms"), path)
	}
	if _, err := os.Lstat(path); err != nil {
		return nil, errors.New("SLH rekey private key file is unavailable")
	}
	encoded, err := slhReadLimited(path, maxBytes)
	if err != nil {
		return nil, err
	}
	defer clear(encoded)
	block, rest := pem.Decode(encoded)
	if block == nil || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("existing rekey key must be one PEM block")
	}
	passwordPath := ctx.String("password-file")
	var password []byte
	if passwordPath != "" {
		password, err = slhReadPassword(passwordPath, maxBytes)
		if err != nil {
			return nil, err
		}
	}
	defer clear(password)
	options := []pemutil.Options{pemutil.WithFilename(path)}
	if len(password) != 0 {
		options = append(options, pemutil.WithPassword(password))
	}
	parsed, err := pemutil.Parse(encoded, options...)
	if err != nil {
		return nil, err
	}
	signer, ok := parsed.(crypto.Signer)
	if !ok {
		return nil, errors.New("existing SLH rekey key is not a signer")
	}
	if _, isSLH := signer.Public().(*slhdsa.PublicKey); isSLH &&
		(block.Type != "ENCRYPTED PRIVATE KEY" || len(password) == 0) {
		return nil, errors.New("local SLH rekey key requires encrypted PKCS#8")
	}
	return signer, nil
}
