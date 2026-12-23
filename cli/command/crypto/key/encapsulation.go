// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package key

import (
	"bytes"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/command"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/flags"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite/localkey"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

func encapsulateCommand() cli.Command {
	return cli.Command{
		Name:        "encapsulate",
		Usage:       "encapsulate a fresh shared secret for a KEM public key",
		UsageText:   "bigfoot crypto key encapsulate <public-key> <ciphertext-file> --secret-out <file>",
		Description: "Use a PEM or DER SubjectPublicKeyInfo and two new files in an operator-controlled directory. Protect the 32-byte secret and authenticate it in the consuming protocol.",
		Flags:       []cli.Flag{secretFlag()},
		Action:      command.ActionFunc(encapsulateAction),
	}
}

func decapsulateCommand() cli.Command {
	return cli.Command{
		Name:        "decapsulate",
		Usage:       "decapsulate a ciphertext using an encrypted KEM private key",
		UsageText:   "bigfoot crypto key decapsulate <private-key> <ciphertext-file> --secret-out <file> [--password-file <file>]",
		Description: "Only use encrypted PKCS#8. The output is an unauthenticated 32-byte secret. A same-length altered ciphertext can yield a different secret without an error. Authenticate it before use.",
		Flags:       []cli.Flag{secretFlag(), flags.PasswordFile},
		Action:      command.ActionFunc(decapsulateAction),
	}
}

func secretFlag() cli.StringFlag {
	return cli.StringFlag{Name: "secret-out", Usage: "New private output file for the shared secret. Standard output is forbidden."}
}

func encapsulateAction(ctx *cli.Context) error {
	if err := errs.NumberOfArguments(ctx, 2); err != nil {
		return err
	}
	ciphertext, secret := ctx.Args().Get(1), ctx.String("secret-out")
	if err := checkNewPaths(ciphertext, secret); err != nil {
		return err
	}
	data, err := readRegular(ctx.Args().First(), maxProfileFile)
	if err != nil {
		return err
	}
	defer clear(data)
	if bytes.HasPrefix(data, []byte("-----BEGIN ")) {
		block, rest := pem.Decode(data)
		if block == nil || block.Type != "PUBLIC KEY" || len(block.Headers) > 0 || len(bytes.TrimSpace(rest)) > 0 {
			return errors.New("expected one KEM public key")
		}
		data = block.Bytes
	}
	pub, err := mlkem.ParseSPKI(data)
	if err != nil {
		return errors.New("expected a KEM SubjectPublicKeyInfo")
	}
	ct, ss, err := mlkem.Encapsulate(pub)
	defer clear(ss)
	if err != nil {
		return errors.New("encapsulation failed")
	}
	if err = writeExclusive(ciphertext, ct); err != nil {
		return err
	}
	if err = writeExclusive(secret, ss); err != nil {
		return fmt.Errorf("ciphertext saved, secret output failed: %w", err)
	}
	return nil
}

func decapsulateAction(ctx *cli.Context) error {
	if err := errs.NumberOfArguments(ctx, 2); err != nil {
		return err
	}
	output := ctx.String("secret-out")
	if err := checkNewPaths(output); err != nil {
		return err
	}
	name := ctx.Args().First()
	data, err := readRegular(name, maxProfileFile)
	if err != nil {
		return err
	}
	defer clear(data)
	if isEncryptedDER(data) {
		data = pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: data})
	}
	if !bytes.HasPrefix(data, []byte("-----BEGIN ENCRYPTED PRIVATE KEY-----")) {
		return errors.New("encrypted PKCS#8 required")
	}
	block, rest := pem.Decode(data)
	if block == nil || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 || !pemutil.IsProtectedKEMEnvelope(block.Bytes) {
		return errors.New("invalid encrypted KEM envelope")
	}
	parsed, err := parseLocalPEM(ctx, name, data, false)
	if err != nil {
		return errors.New("cannot open encrypted KEM key")
	}
	k, ok := parsed.(*mlkem.PrivateKey)
	if !ok {
		return errors.New("expected a KEM private key")
	}
	defer k.Destroy()
	ct, err := readRegular(ctx.Args().Get(1), int64(k.Profile().CiphertextSize()))
	if err != nil {
		return err
	}
	ss, err := mlkem.Decapsulate(k, ct)
	defer clear(ss)
	if err != nil {
		return errors.New("decapsulation failed")
	}
	return writeExclusive(output, ss)
}

func isEncryptedDER(der []byte) bool {
	var envelope struct {
		Algorithm  struct{ OID asn1.ObjectIdentifier }
		Ciphertext []byte
	}
	if len(der) > maxProfileFile {
		return false
	}
	rest, err := asn1.Unmarshal(der, &envelope)
	return err == nil && len(rest) == 0 && envelope.Algorithm.OID.Equal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13})
}

func parseLocalDER(ctx *cli.Context, name string, b []byte) (any, error) {
	if isEncryptedDER(b) {
		return parseLocalPEM(ctx, name, pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: b}), false)
	}
	k, err := pemutil.ParseDER(b)
	if err != nil {
		return nil, err
	}
	if priv, ok := k.(*mlkem.PrivateKey); ok {
		priv.Destroy()
		return nil, errors.New("encrypted PKCS#8 required")
	}
	return k, nil
}

// Private conversion changes only the armor and never emits cleartext.
// The private signing-key handle does not support re-export.
func formatProfile(ctx *cli.Context, k any, input []byte, toPEM, toDER bool) (bool, error) {
	if _, ok := k.(*localkey.Signer); ok {
		return true, errors.New("composite signing keys cannot be exported")
	}
	_, private := k.(*mlkem.PrivateKey)
	der, public, err := profileSPKI(k)
	if err != nil {
		return true, err
	}
	if !private && !public {
		return false, nil
	}
	if !toPEM && !toDER || ctx.Bool("insecure") || ctx.Bool("no-password") || ctx.Bool("force") {
		return true, errors.New("only protected whole-key PEM or DER conversion is supported")
	}
	typ := "PUBLIC KEY"
	if private {
		typ = "ENCRYPTED PRIVATE KEY"
		der = input
		if block, rest := pem.Decode(input); block != nil {
			if block.Type != typ || len(bytes.TrimSpace(rest)) != 0 {
				return true, errors.New("invalid encrypted key")
			}
			der = block.Bytes
		}
		if !isEncryptedDER(der) {
			return true, errors.New("encrypted PKCS#8 required")
		}
	}
	out := ctx.String("out")
	if toPEM {
		der = pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
	}
	if !private && out == "" {
		_, err := fmt.Print(string(der))
		return true, err
	}
	if strings.TrimSpace(out) == "" {
		return true, errors.New("private key output requires --out")
	}
	return true, writeExclusive(out, der)
}
