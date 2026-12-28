// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	casdk "github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/command"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/step"
	"github.com/urfave/cli"
)

func issuerInitCommand() cli.Command {
	return cli.Command{
		Name:      "init",
		Usage:     "initialize a local issuer registry and sign its first CSR with an existing key",
		UsageText: "bigfoot ca issuer init <manifest.json> --offline --registry-dir <new-directory> --registry-config <new-file> [--json]",
		Description: `Use an operator-controlled manifest and an explicitly selected existing
key. The public key and other-role inventory are required. The new registry
records its intent before creating the CSR. This command never resumes an
existing site, generates a key, activates an issuer or approves an anchor.
The independently retained configuration file must be new and outside the
registry directory. It is reserved before initialization and synchronized
before the result is printed. If output fails afterwards, initial-csr can read
the exact request using that configuration. A failed initialization retains
durable site evidence; do not delete it and retry an uncertain signing attempt.`,
		Flags: []cli.Flag{
			cli.StringFlag{Name: "registry-dir", EnvVar: step.IgnoreEnvVar, Usage: "New absolute registry directory, or existing empty private directory"},
			cli.StringFlag{Name: "registry-config", EnvVar: step.IgnoreEnvVar, Usage: "New absolute file for the independently retained public configuration"},
			cli.BoolFlag{Name: "offline", EnvVar: step.IgnoreEnvVar, Usage: "Confirm local initialization under operator control with every writer stopped"},
			cli.BoolFlag{Name: "json", EnvVar: step.IgnoreEnvVar, Usage: "Write public references and the signed CSR as JSON"},
			cli.DurationFlag{Name: "timeout", EnvVar: step.IgnoreEnvVar, Value: 300 * time.Second, Usage: "Deadline checked between stages; cannot interrupt a synchronous provider call"},
		},
		Action: command.ActionFunc(issuerInitAction),
	}
}

func issuerInitAction(ctx *cli.Context) (err error) {
	directory, output := ctx.String("registry-dir"), ctx.String("registry-config")
	if ctx.NArg() != 1 || !ctx.Bool("offline") || ctx.Duration("timeout") <= 0 ||
		!issuerInitOutputPath(directory) || !issuerInitOutputPath(output) {
		return errors.New("issuer: supply one manifest, --offline, absolute registry/output paths and a positive timeout")
	}
	relative, relErr := filepath.Rel(directory, output)
	if relErr == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return errors.New("issuer: retain the configuration outside the registry directory")
	}
	manifest, err := filepath.Abs(ctx.Args().First())
	if err != nil {
		return errors.New("issuer: invalid initialization manifest path")
	}
	f, err := os.OpenFile(output, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return errors.New("issuer: cannot reserve a new configuration file")
	}
	info, statErr := f.Stat()
	writing := false
	defer func() {
		if f.Close() != nil {
			err = errors.Join(err, errors.New("issuer: cannot close configuration output"))
		}
		if !writing && statErr == nil {
			// Remove only this invocation's empty reservation. Never remove an
			// output after a write attempt or a file replaced by another actor.
			current, readErr := os.Lstat(output)
			if readErr != nil || !os.SameFile(info, current) || current.Size() != 0 || os.Remove(output) != nil {
				err = errors.Join(err, errors.New("issuer: could not remove empty output reservation"))
			}
		}
	}()
	if statErr != nil || !info.Mode().IsRegular() {
		return errors.New("issuer: invalid configuration output")
	}
	if runtime.GOOS != "windows" {
		parent, openErr := os.Open(filepath.Dir(output))
		if openErr != nil {
			return errors.New("issuer: cannot open configuration directory for synchronization")
		}
		syncErr := parent.Sync()
		closeErr := parent.Close()
		if syncErr != nil || closeErr != nil {
			return errors.New("issuer: cannot synchronize configuration directory")
		}
	}
	call, cancel := context.WithTimeout(context.Background(), ctx.Duration("timeout"))
	defer cancel()
	result, err := casdk.InitializeIssuerRegistry(call, directory, manifest)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(result.Configuration)
	if err != nil {
		return errors.New("issuer: cannot encode configuration output")
	}
	writing = true
	if _, err := f.Write(raw); err != nil {
		return errors.New("issuer: configuration output failed; retain the initialized site")
	}
	if err := f.Sync(); err != nil {
		return errors.New("issuer: configuration synchronization failed; retain the initialized site")
	}
	csr := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: result.CSR}))
	response := struct {
		Authority  string `json:"authority"`
		Generation string `json:"generation"`
		KeyRef     string `json:"keyRef"`
		SHA256     string `json:"sha256"`
		CSR        string `json:"csr"`
	}{
		Authority:  result.Configuration.Site.Authority.String(),
		Generation: result.Generation.String(),
		KeyRef:     inventoryHex(result.Configuration.Site.KeyPlan),
		SHA256:     inventoryHex(result.Configuration.CSR),
		CSR:        csr,
	}
	if ctx.Bool("json") {
		return json.NewEncoder(ctx.App.Writer).Encode(response)
	}
	_, err = fmt.Fprintf(ctx.App.Writer, "Authority %s\nGeneration %s\nKey reference %s\nCSR SHA-256 %s\n%s", response.Authority, response.Generation, response.KeyRef, response.SHA256, csr)
	return err
}

func issuerInitOutputPath(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path && !strings.HasPrefix(path, `\`) && !strings.ContainsAny(path, "\r\n\x00")
}
