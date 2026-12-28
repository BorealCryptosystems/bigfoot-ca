// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/command"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/step"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/google/uuid"
	"github.com/urfave/cli"
)

func issuerCommand() cli.Command {
	return cli.Command{
		Name:  "issuer",
		Usage: "manage public issuer material in a stopped local registry",
		Subcommands: cli.Commands{
			issuerInitCommand(),
			issuerBackupCommand(),
			issuerRestoreCommand(),
			issuerRefreshCommand(),
			issuerConversionCommand(),
			issuerContinuityCommand(),
			issuerEnrollCommand(),
			issuerLocalCommand("csr", "read an existing issuer CSR by enrollment ID without invoking a signer", "<enrollment-id>", issuerCSRAction),
			issuerBootstrapCommand("prepare-first"),
			issuerBootstrapCommand("publish-first-crl"),
			issuerBootstrapCommand("activate-first"),
			issuerBootstrapCommand("prepare-next"),
			issuerBootstrapCommand("publish-next-crl"),
			issuerLocalCommand("crl-scope", "register a CRL population without publishing or activating it", "<scope.json>", issuerScopeAction),
			issuerParentCommand(),
			issuerLocalCommand("trust", "archive an explicitly approved trust anchor", "<anchor.pem>", issuerTrustAction,
				cli.StringFlag{Name: "fingerprint", EnvVar: step.IgnoreEnvVar, Usage: "Independently authenticated lowercase SHA-256 of the anchor certificate DER"}),
			issuerLocalCommand("import", "archive an issuer chain under an already approved anchor", "<chain.pem>", issuerImportAction,
				cli.StringFlag{Name: "generation", EnvVar: step.IgnoreEnvVar, Usage: "Canonical issuer generation UUID"},
				cli.StringFlag{Name: "key-ref", EnvVar: step.IgnoreEnvVar, Usage: "Lowercase SHA-256 signer reference from the approved key plan"},
				cli.StringFlag{Name: "anchor", EnvVar: step.IgnoreEnvVar, Usage: "Lowercase SHA-256 of the already approved anchor DER"}),
			issuerLocalCommand("initial-csr", "read the exact initial signed CSR without invoking a signer", "", issuerInitialCSRAction),
		},
	}
}

func issuerLocalCommand(name, usage, args string, action func(*cli.Context) error, extra ...cli.Flag) cli.Command {
	flags := []cli.Flag{
		cli.StringFlag{Name: "registry-dir", EnvVar: step.IgnoreEnvVar, Usage: "Existing stopped registry site"},
		cli.StringFlag{Name: "registry-config", EnvVar: step.IgnoreEnvVar, Usage: "Independently retained canonical public registry configuration"},
		cli.BoolFlag{Name: "offline", EnvVar: step.IgnoreEnvVar, Usage: "Confirm that every writer is stopped and the directory is operator-controlled"},
		cli.BoolFlag{Name: "json", EnvVar: step.IgnoreEnvVar, Usage: "Write public results as JSON"},
	}
	return cli.Command{
		Name:      name,
		Usage:     usage,
		UsageText: "bigfoot ca issuer " + name + " " + args + " --offline --registry-dir <directory> --registry-config <file> [command-flags]",
		Description: `These operations are strictly local. Stop all writers and use an
operator-controlled directory. The independently retained registry configuration
must match the existing site. No signer is opened and no network call is made.
Trust archives one anchor after checking its independently authenticated DER
fingerprint. Import requires a PEM chain ordered from that approved anchor to
the issuing CA, including both. A root that is itself the issuer uses one
certificate. Neither operation activates an issuer or selects active trust.
Initial-csr returns the original signed public request, never a new signature.
Errors after a durable write or during output do not imply that nothing changed.`,
		Flags:  append(flags, extra...),
		Action: command.ActionFunc(action),
	}
}

func issuerLocalConfiguration(ctx *cli.Context, arguments int) (registry.Config, error) {
	var cfg registry.Config
	if ctx.NArg() != arguments || !ctx.Bool("offline") || ctx.String("registry-dir") == "" || ctx.String("registry-config") == "" {
		return cfg, errors.New("issuer: supply the required arguments, --offline, registry directory and pinned configuration")
	}
	raw, err := issuerReadFile(ctx.String("registry-config"), 2<<20)
	if err != nil {
		return cfg, err
	}
	defer clear(raw)
	cfg, err = registry.ReadInventoryConfiguration(bytes.NewReader(raw))
	if err != nil {
		return cfg, errors.New("issuer: invalid pinned registry configuration")
	}
	return cfg, nil
}

func issuerOpen(ctx *cli.Context, arguments int) (*registry.Store, registry.Config, error) {
	cfg, err := issuerLocalConfiguration(ctx, arguments)
	if err != nil {
		return nil, cfg, err
	}
	s, err := registry.Open(ctx.String("registry-dir"), cfg)
	return s, cfg, err
}

type issuerArchiveResult struct {
	Authority  string `json:"authority"`
	Anchor     string `json:"anchor"`
	Generation string `json:"generation,omitempty"`
	Version    string `json:"version,omitempty"`
	Chain      string `json:"chain,omitempty"`
}

func issuerArchiveOutput(ctx *cli.Context, result issuerArchiveResult) error {
	if ctx.Bool("json") {
		return json.NewEncoder(ctx.App.Writer).Encode(result)
	}
	_, err := fmt.Fprintf(ctx.App.Writer, "Authority %s\nArchived anchor %s\n", result.Authority, result.Anchor)
	if err == nil && result.Generation != "" {
		_, err = fmt.Fprintf(ctx.App.Writer, "Generation %s\nCertificate %s\nChain %s\n", result.Generation, result.Version, result.Chain)
	}
	if err == nil {
		_, err = fmt.Fprintln(ctx.App.Writer, "No issuer activation or active trust selection performed.")
	}
	return err
}

func issuerTrustAction(ctx *cli.Context) error {
	expected, err := issuerParseDigest(ctx.String("fingerprint"))
	if err != nil {
		return err
	}
	certs, err := issuerReadCertificates(ctx.Args().First(), 1)
	if err != nil {
		return err
	}
	if sha256.Sum256(certs[0]) != expected {
		return errors.New("issuer: anchor fingerprint mismatch")
	}
	s, cfg, err := issuerOpen(ctx, 1)
	if err != nil {
		return err
	}
	err = s.PinAnchor(certs[0], expected, time.Now().UTC())
	if err = errors.Join(err, s.Close()); err != nil {
		return err
	}
	return issuerArchiveOutput(ctx, issuerArchiveResult{Authority: cfg.Site.Authority.String(), Anchor: inventoryHex(expected)})
}

func issuerImportAction(ctx *cli.Context) error {
	id, err := uuid.Parse(ctx.String("generation"))
	if err != nil || id == uuid.Nil || id.String() != ctx.String("generation") {
		return errors.New("issuer: invalid canonical generation UUID")
	}
	keyRef, err := issuerParseDigest(ctx.String("key-ref"))
	if err != nil {
		return err
	}
	anchor, err := issuerParseDigest(ctx.String("anchor"))
	if err != nil {
		return err
	}
	certs, err := issuerReadCertificates(ctx.Args().First(), composite.MaxTransportCertificates-1)
	if err != nil {
		return err
	}
	if sha256.Sum256(certs[0]) != anchor {
		return errors.New("issuer: chain must start with the approved anchor")
	}
	s, cfg, err := issuerOpen(ctx, 1)
	if err != nil {
		return err
	}
	path, err := s.RegisterPath(id, keyRef, anchor, certs[1:], time.Now().UTC())
	if err = errors.Join(err, s.Close()); err != nil {
		return err
	}
	return issuerArchiveOutput(ctx, issuerArchiveResult{
		Authority: cfg.Site.Authority.String(), Anchor: inventoryHex(anchor),
		Generation: path.Generation.String(), Version: inventoryHex(path.Version), Chain: inventoryHex(path.Chain),
	})
}

func issuerInitialCSRAction(ctx *cli.Context) error {
	s, cfg, err := issuerOpen(ctx, 0)
	if err != nil {
		return err
	}
	der, err := s.InitialCSR()
	if err = errors.Join(err, s.Close()); err != nil {
		return err
	}
	raw := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
	if ctx.Bool("json") {
		return json.NewEncoder(ctx.App.Writer).Encode(struct {
			Authority string `json:"authority"`
			Attempt   string `json:"attempt"`
			SHA256    string `json:"sha256"`
			CSR       string `json:"csr"`
		}{cfg.Site.Authority.String(), cfg.Site.Attempt.String(), inventoryHex(cfg.CSR), string(raw)})
	}
	_, err = ctx.App.Writer.Write(raw)
	return err
}
