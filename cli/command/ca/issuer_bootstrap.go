// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	casdk "github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/command"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/step"
	"github.com/urfave/cli"
)

func issuerBootstrapCommand(name string) cli.Command {
	usage := map[string]string{
		"prepare-first":     "prepare an inactive first issuer revision",
		"publish-first-crl": "publish one first CRL for an exact prepared candidate",
		"activate-first":    "activate the exact first issuer revision after CRL verification",
		"prepare-next":      "prepare an inactive revision against an exact active base",
		"publish-next-crl":  "publish one new CRL scope for an exact next revision",
	}
	flags := []cli.Flag{
		cli.StringFlag{Name: "ca-config", EnvVar: step.IgnoreEnvVar, Usage: "Operator-controlled ca.json with explicit issuer selection"},
		cli.BoolFlag{Name: "offline", EnvVar: step.IgnoreEnvVar, Usage: "Confirm all writers are stopped and local files are operator-controlled"},
		cli.BoolFlag{Name: "json", EnvVar: step.IgnoreEnvVar, Usage: "Write public results as JSON; activation returns the service document"},
		cli.DurationFlag{Name: "timeout", EnvVar: step.IgnoreEnvVar, Value: 300 * time.Second, Usage: "Deadline checked between stages, not an interruption of synchronous provider calls"},
	}
	if name != "prepare-first" && name != "prepare-next" {
		flags = append(flags, cli.StringFlag{Name: "candidate", EnvVar: step.IgnoreEnvVar, Usage: "Exact lowercase SHA-256 returned by the preparation command"})
	}
	if name == "publish-first-crl" || name == "publish-next-crl" {
		flags = append(flags, cli.StringFlag{Name: "scope", EnvVar: step.IgnoreEnvVar, Usage: "Exact lowercase SHA-256 returned by crl-scope"})
	}
	description := `These local operations use the existing registry and signer services.
Preparation does not activate or publish. Publication signs only the named new
scope, checks the configured local listener binding and refuses any previously
reserved scope. Activation requires the exact candidate and all existing CRL,
policy, trust, key-possession and role-separation checks. No listener is started
and no network request is made. The registry must have no active revision.
Retain activation JSON as a separate issuer-runtime document before starting
the server. An output or cleanup failure can follow a committed operation;
inspect durable state instead of repeating an uncertain operation.`
	if name == "prepare-next" || name == "publish-next-crl" {
		flags = append(flags,
			cli.StringFlag{Name: "active-config", EnvVar: step.IgnoreEnvVar, Usage: "Current ca.json independently pinning the active selection"},
			cli.StringFlag{Name: "issuer-runtime", EnvVar: step.IgnoreEnvVar, Usage: "Current local runtime document without a pending revision"},
		)
		description = `Stop all writers before these local operations. --active-config
and --issuer-runtime pin the current selection; --ca-config supplies the next
issuer selection. Only root, issuers and issuerBindings may change in that
configuration. The manifest supplies its approval, policies and sources against
the exact current revision. Preparation creates an inactive proposal. Publication
signs only a new scope and refuses any existing reservation. Neither operation
activates, starts a listener, contacts a remote service or repeats an uncertain
PKI effect. Retain the candidate digest and inspect durable state after errors.
Load the prepared candidate explicitly for authenticated validation/activation.`
	}
	return cli.Command{
		Name: name, Usage: usage[name],
		UsageText:   "bigfoot ca issuer " + name + " <bootstrap.json> --offline --ca-config <ca.json> [command-flags]",
		Description: description,
		Flags:       flags,
		Action:      command.ActionFunc(func(ctx *cli.Context) error { return issuerBootstrapAction(ctx, name) }),
	}
}

func issuerBootstrapAction(ctx *cli.Context, operation string) error {
	if ctx.NArg() != 1 || !ctx.Bool("offline") || ctx.String("ca-config") == "" || ctx.Duration("timeout") <= 0 {
		return errors.New("issuer: supply one bootstrap manifest, --offline, --ca-config and a positive timeout")
	}
	next := operation == "prepare-next" || operation == "publish-next-crl"
	if next && (ctx.String("active-config") == "" || ctx.String("issuer-runtime") == "") {
		return errors.New("issuer: next revision requires --active-config and --issuer-runtime")
	}
	var candidate, scope registry.Digest
	var err error
	if operation != "prepare-first" && operation != "prepare-next" {
		if candidate, err = issuerParseDigest(ctx.String("candidate")); err != nil {
			return err
		}
	}
	if operation == "publish-first-crl" || operation == "publish-next-crl" {
		if scope, err = issuerParseDigest(ctx.String("scope")); err != nil {
			return err
		}
	}
	filename, err := filepath.Abs(ctx.Args().First())
	if err != nil {
		return errors.New("issuer: invalid bootstrap manifest path")
	}
	cfg, err := issuerRevisionConfiguration(ctx.String("ca-config"))
	if err != nil {
		return err
	}
	var active *config.Config
	var runtimeFile string
	if next {
		active, err = issuerRevisionConfiguration(ctx.String("active-config"))
		if err != nil {
			return err
		}
		runtimeFile, err = filepath.Abs(ctx.String("issuer-runtime"))
		if err != nil {
			return errors.New("issuer: invalid runtime manifest path")
		}
	}
	bounded, cancel := context.WithTimeout(context.Background(), ctx.Duration("timeout"))
	defer cancel()
	switch operation {
	case "prepare-first":
		candidate, err = casdk.PrepareInitialIssuerRevision(bounded, cfg, filename)
	case "publish-first-crl":
		err = casdk.PublishInitialIssuerCRL(bounded, cfg, filename, candidate, scope)
	case "prepare-next":
		candidate, err = casdk.PrepareNextIssuerRevision(bounded, active, cfg, runtimeFile, filename)
	case "publish-next-crl":
		err = casdk.PublishNextIssuerCRL(bounded, active, cfg, runtimeFile, filename, candidate, scope)
	case "activate-first":
		var result *casdk.IssuerServiceFile
		result, err = casdk.ActivateInitialIssuerRevision(bounded, cfg, filename, candidate)
		if result != nil {
			var outputErr error
			if ctx.Bool("json") {
				outputErr = json.NewEncoder(ctx.App.Writer).Encode(result)
			} else {
				_, outputErr = fmt.Fprintf(ctx.App.Writer, "Activated revision %d candidate %x\n", result.Revision.Number, result.Revision.Candidate)
			}
			return errors.Join(err, outputErr)
		}
	default:
		return errors.New("issuer: invalid bootstrap operation")
	}
	if err != nil {
		return err
	}
	if ctx.Bool("json") {
		return json.NewEncoder(ctx.App.Writer).Encode(struct {
			Candidate string `json:"candidate"`
		}{Candidate: fmt.Sprintf("%x", candidate)})
	}
	_, err = fmt.Fprintf(ctx.App.Writer, "Completed %s for candidate %x; no issuer activated.\n", operation, candidate)
	return err
}

func issuerRevisionConfiguration(filename string) (*config.Config, error) {
	raw, err := issuerReadFile(filename, config.MaxConfigurationFileSize)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	cfg, err := config.ParseConfigurationBytes(raw, filename)
	if err != nil {
		return nil, errors.New("issuer: invalid CA configuration")
	}
	return cfg, nil
}

func issuerScopeAction(ctx *cli.Context) (err error) {
	raw, err := issuerReadFile(ctx.Args().First(), registry.MaxRevisionBytes)
	if err != nil {
		return err
	}
	defer clear(raw)
	var scope registry.CRLScope
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&scope) != nil {
		return errors.New("issuer: invalid CRL scope document")
	}
	// Require the canonical typed JSON representation. This rejects duplicate
	// keys, case aliases, trailing data and alternate numeric interpretations.
	want, err := json.Marshal(scope)
	if err != nil {
		return errors.New("issuer: invalid CRL scope document")
	}
	var compact bytes.Buffer
	if json.Compact(&compact, raw) != nil || !bytes.Equal(compact.Bytes(), want) {
		return errors.New("issuer: use the canonical CRL scope JSON representation")
	}
	s, _, err := issuerOpen(ctx, 1)
	if err != nil {
		return err
	}
	ref, err := s.RegisterCRLScope(scope)
	err = errors.Join(err, s.Close())
	if err != nil {
		return err
	}
	if ctx.Bool("json") {
		return json.NewEncoder(ctx.App.Writer).Encode(struct {
			Scope string `json:"scope"`
		}{Scope: fmt.Sprintf("%x", ref)})
	}
	_, err = fmt.Fprintf(ctx.App.Writer, "Registered CRL scope %x; no publication or activation.\n", ref)
	return err
}
