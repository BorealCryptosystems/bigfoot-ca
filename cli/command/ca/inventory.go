// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/command"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/step"
	"github.com/urfave/cli"
)

func inventoryCommand() cli.Command {
	return cli.Command{
		Name:      "inventory",
		Usage:     "report local X.509 dependencies and operator observations",
		UsageText: "bigfoot ca inventory --registry-dir <directory> --registry-config <file> [--observations <file>] [--retire-key <sha256>] [--json]",
		Description: `Stop every writer first. This local command reads the existing registry
under its owner lock. Supply the operator-pinned canonical registry.json.
It does not open a signer, contact a server, change trust or grant retirement.
Observations are operator-supplied historical evidence references, not an
independent verification of a TLS trace. Missing clients and directions are
unknown. An available root is not proof that a client selected it.
Protect reports according to local inventory retention policy.`,
		Action: command.ActionFunc(inventoryAction),
		Flags: []cli.Flag{
			cli.StringFlag{Name: "registry-dir", EnvVar: step.IgnoreEnvVar, Usage: "Existing stopped registry site"},
			cli.StringFlag{Name: "registry-config", EnvVar: step.IgnoreEnvVar, Usage: "Operator-pinned canonical public registry configuration"},
			cli.StringFlag{Name: "observations", EnvVar: step.IgnoreEnvVar, Usage: "Local schema-1 observation JSON; omitted means no client observations"},
			cli.StringSliceFlag{Name: "retire-key", EnvVar: step.IgnoreEnvVar, Usage: "Canonical material SHA-256 from the inventory; repeat for up to 256 keys"},
			cli.BoolFlag{Name: "json", EnvVar: step.IgnoreEnvVar, Usage: "Write the full structured report"},
			cli.StringFlag{Name: "as-of", EnvVar: step.IgnoreEnvVar, Usage: "RFC3339 report instant; defaults to the current time, not a freshness guarantee"},
			cli.IntFlag{Name: "max-read-rows", EnvVar: step.IgnoreEnvVar, Value: 100000, Usage: "Maximum visited rows including reference lookups"},
			cli.Int64Flag{Name: "max-read-bytes", EnvVar: step.IgnoreEnvVar, Value: 64 << 20, Usage: "Maximum selected decoding bytes including reference lookups"},
			cli.Int64Flag{Name: "max-observation-bytes", EnvVar: step.IgnoreEnvVar, Value: 4 << 20, Usage: "Observation file byte bound, at most 67108864"},
			cli.DurationFlag{Name: "timeout", EnvVar: step.IgnoreEnvVar, Value: 300 * time.Second, Usage: "Supervision deadline, not an expected execution duration"},
		},
	}
}

func inventoryInput(path string, maxBytes int64, read func(io.Reader) error) error {
	prior, err := os.Lstat(path)
	if err != nil || !prior.Mode().IsRegular() || prior.Size() < 1 || prior.Size() > maxBytes {
		return errors.New("inventory: input is not a bounded regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return errors.New("inventory: cannot open local input")
	}
	info, statErr := f.Stat()
	if statErr != nil || !os.SameFile(prior, info) || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > maxBytes {
		return errors.Join(errors.New("inventory: input is not a bounded regular file"), closeInventoryInput(f))
	}
	readErr := read(io.LimitReader(f, maxBytes+1))
	closeErr := closeInventoryInput(f)
	if readErr != nil {
		if errors.Is(readErr, registry.ErrInventoryLimit) || errors.Is(readErr, registry.ErrInvalid) {
			return errors.Join(readErr, closeErr)
		}
		return errors.Join(errors.New("inventory: unreadable local input"), closeErr)
	}
	if closeErr != nil {
		return errors.New("inventory: cannot close local input")
	}
	return nil
}

func closeInventoryInput(f *os.File) error {
	if err := f.Close(); err != nil {
		return errors.New("inventory: cannot close local input")
	}
	return nil
}

func inventoryAction(ctx *cli.Context) error {
	limits := registry.InventoryLimits{MaxRows: ctx.Int("max-read-rows"), MaxBytes: ctx.Int64("max-read-bytes")}
	fileLimit := ctx.Int64("max-observation-bytes")
	if ctx.NArg() != 0 || ctx.String("registry-dir") == "" || ctx.String("registry-config") == "" ||
		limits.MaxRows < 1 || limits.MaxBytes < 1 || fileLimit < 1 || fileLimit > 64<<20 || ctx.Duration("timeout") <= 0 {
		return errors.New("inventory: supply a registry directory, pinned configuration and positive limits")
	}
	at := time.Now().UTC()
	if ctx.IsSet("as-of") {
		var err error
		at, err = time.Parse(time.RFC3339Nano, ctx.String("as-of"))
		if err != nil {
			return errors.New("inventory: invalid report instant")
		}
	}
	var keys []registry.Digest
	for _, text := range ctx.StringSlice("retire-key") {
		if len(keys) >= 256 || len(text) != 64 || strings.ToLower(text) != text {
			return errors.New("inventory: invalid retirement key identity")
		}
		var key registry.Digest
		if _, err := hex.Decode(key[:], []byte(text)); err != nil {
			return errors.New("inventory: invalid retirement key identity")
		}
		keys = append(keys, key)
	}
	var cfg registry.Config
	if err := inventoryInput(ctx.String("registry-config"), 2<<20, func(r io.Reader) error {
		var err error
		cfg, err = registry.ReadInventoryConfiguration(r)
		return err
	}); err != nil {
		return err
	}
	obs := registry.InventoryObservations{Schema: 1, Authority: cfg.Site.Authority.String()}
	if ctx.IsSet("observations") {
		if err := inventoryInput(ctx.String("observations"), fileLimit, func(r io.Reader) error {
			var err error
			obs, err = registry.ReadInventoryObservations(r, fileLimit)
			return err
		}); err != nil {
			return err
		}
	}
	call, cancel := context.WithTimeout(context.Background(), ctx.Duration("timeout"))
	defer cancel()
	report, err := registry.InspectInventoryReport(call, ctx.String("registry-dir"), cfg, obs, keys, at, limits)
	if err != nil {
		return err
	}
	if ctx.Bool("json") {
		return json.NewEncoder(ctx.App.Writer).Encode(inventoryJSONView(report))
	}
	return writeInventoryText(ctx.App.Writer, report)
}

func writeInventoryText(w io.Writer, r registry.InventoryReport) error {
	if _, err := fmt.Fprintf(w, "Authority %s, epoch %d, revision %d\n%d issuances, %d archived paths, %d CRL scopes\n", r.Inventory.Authority, r.Inventory.Epoch, r.Inventory.Revision.Number, len(r.Inventory.Issuances), len(r.Inventory.Paths), len(r.Inventory.CRLs)); err != nil {
		return err
	}
	for _, path := range r.Inventory.Paths {
		if _, err := fmt.Fprintf(w, "Path %x, generation %s (anchor to issuer):\n", path.Path.Chain, path.Path.Generation); err != nil {
			return err
		}
		for _, c := range path.Certificates {
			if _, err := fmt.Fprintf(w, "  key %x, SPKI OID %s, certificate signature OID %s\n", c.Key, c.KeyOID, c.SignatureOID); err != nil {
				return err
			}
			for _, key := range c.Components {
				if _, err := fmt.Fprintf(w, "    component %x\n", key); err != nil {
					return err
				}
			}
		}
	}
	for _, item := range r.Inventory.Issuances {
		if _, err := fmt.Fprintf(w, "Issuance %s: %s, serial %s, path %x\n", item.ID, item.State, item.Serial, item.Path.Chain); err != nil {
			return err
		}
	}
	for _, c := range r.CurrentCRLs {
		if _, err := fmt.Fprintf(w, "CRL scope %x: DER %x, at report %s\n", c.Scope, c.Fingerprint, c.AtReport); err != nil {
			return err
		}
	}
	for _, c := range r.Clients {
		if len(c.Observations) == 0 {
			if _, err := fmt.Fprintf(w, "Client %s: UNKNOWN\n", c.ID); err != nil {
				return err
			}
		}
		directions := map[string]bool{}
		for _, d := range c.Observations {
			directions[d.Observation.Purpose] = true
		}
		for _, direction := range []string{"enrollment", "tls-server", "tls-client", "crl"} {
			status := "UNKNOWN"
			if directions[direction] {
				status = "OBSERVED (historical)"
			}
			if _, err := fmt.Fprintf(w, "  Client %s %s: %s\n", c.ID, direction, status); err != nil {
				return err
			}
		}
		for _, d := range c.Observations {
			if _, err := fmt.Fprintf(w, "Client %s, use %s, %s at %s: %d retirement-key dependencies; evidence %s\n", c.ID, d.Observation.Use, d.Observation.Purpose, d.Observation.ObservedAt, len(d.Affected), d.Observation.EvidenceSHA256); err != nil {
				return err
			}
			if _, err := fmt.Fprintf(w, "  Selected path %x; anchor available=%t; chain within validity at observation=%t\n", d.SelectedPath.Chain, d.AnchorAvailable, d.ChainWithinValidityAtObservation); err != nil {
				return err
			}
			for _, key := range d.Affected {
				if _, err := fmt.Fprintf(w, "  Affected key %x\n", key); err != nil {
					return err
				}
			}
			if d.CRLStatus != nil {
				if _, err := fmt.Fprintf(w, "  Observed CRL current DER=%t; at observation=%s; at report=%s\n", d.CRLStatus.DERCurrent, d.CRLStatus.AtObservation, d.CRLStatus.AtReport); err != nil {
					return err
				}
			}
		}
		for _, a := range c.Alternatives {
			if _, err := fmt.Fprintf(w, "  Observed alternatives for %s/%s: %s\n", a.Use, a.Purpose, strings.Join(a.Evidence, ", ")); err != nil {
				return err
			}
		}
	}
	for _, id := range r.Unobserved {
		if _, err := fmt.Fprintf(w, "Issued certificate without observation: %s\n", id); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintf(w, "Read cost: %d rows, %d selected bytes\n", r.Inventory.ReadCost.Rows, r.Inventory.ReadCost.Bytes); err != nil {
		return err
	}
	_, err := fmt.Fprintf(w, "%d issued certificates without client observation. Unlisted clients and directions: UNKNOWN.\nOperator-supplied historical observations; no retirement authorization. Use --json for all certificate, TLS and CRL details.\n", len(r.Unobserved))
	return err
}
