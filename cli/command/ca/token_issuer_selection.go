// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
)

// A confirmation authorizes these exact DER bytes. Do not silently choose
// the first CSR from a bundle or skip a leading object. Signature and profile
// authorization remain the CA's responsibility, as with a supplied digest.
func readSelectedTokenCSR(ctx *cli.Context, path string) (*x509.CertificateRequest, error) {
	limit, err := utils.CompositeMaxBytes(ctx)
	if err != nil {
		return nil, err
	}
	data, err := utils.ReadCompositeFile(path, limit)
	if err != nil {
		return nil, err
	}
	der := data
	if bytes.Contains(data, []byte("-----BEGIN")) {
		input := bytes.TrimSpace(data)
		block, rest := pem.Decode(input)
		if block == nil || block.Type != "CERTIFICATE REQUEST" || len(block.Headers) != 0 ||
			len(bytes.TrimSpace(rest)) != 0 || !bytes.HasPrefix(input, []byte("-----BEGIN CERTIFICATE REQUEST-----")) ||
			bytes.Count(input, []byte("-----BEGIN")) != 1 {
			return nil, errors.New("--cnf-file requires exactly one CSR for issuer selection")
		}
		der = block.Bytes
	}
	return x509.ParseCertificateRequest(der)
}
