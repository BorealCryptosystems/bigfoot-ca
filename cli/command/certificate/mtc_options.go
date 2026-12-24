// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"errors"
	"fmt"

	"github.com/urfave/cli"
)

// Check presence, including explicit empty values. Defaults shared with other
// representations must not force an offline verifier to open a reader.
func rejectMTCOptions(ctx *cli.Context, reason string, names ...string) error {
	for _, name := range names {
		if ctx.IsSet(name) {
			return fmt.Errorf("--%s: %s", name, reason)
		}
	}
	return nil
}

func validateMTCDistributionOptions(ctx *cli.Context) error {
	relative := ctx.String("representation") == "landmark-relative"
	if !relative && ctx.String("representation") != "standalone" &&
		(ctx.IsSet("representation") || ctx.String("representation") != "") {
		return errors.New("invalid MTC certificate representation")
	}
	public := ctx.Bool("public")
	if public || !relative {
		if err := rejectMTCOptions(ctx, "private distribution options require a private landmark-relative proof",
			"distribution-url", "distribution-root", "distribution-client-cert", "distribution-client-key"); err != nil {
			return err
		}
	}
	if !public {
		if err := rejectMTCOptions(ctx, "entry bundle limits require public distribution", "max-entry-bundle-bytes"); err != nil {
			return err
		}
	}
	if !public && !relative {
		return rejectMTCOptions(ctx, "standalone private verification does not use a distribution reader",
			"trust-state-config", "trust-state-anchor", "distribution-timeout",
			"max-checkpoint-age", "max-future-skew", "max-checkpoint-bytes",
			"max-landmark-bytes", "max-active-landmarks", "max-tile-requests")
	}
	return nil
}

func validateMTCIssueOptions(ctx *cli.Context) error {
	if ctx.IsSet("webroot") && ctx.String("webroot") == "" {
		return errors.New("--webroot must not be empty")
	}
	if ctx.String("webroot") != "" {
		if ctx.Bool("standalone") || ctx.IsSet("http-listen") {
			return errors.New("--webroot cannot be used with a standalone listener")
		}
	} else if ctx.IsSet("standalone") && !ctx.Bool("standalone") {
		return errors.New("disabling the standalone listener requires --webroot")
	}
	if ctx.String("lifecycle-operation") == "" {
		if err := rejectMTCOptions(ctx, "MTC lifecycle inputs require --lifecycle-operation",
			"lifecycle-operation", "previous-certificate", "previous-key", "previous-key-password-file",
			"trust-policy", "representation", "proof-lifetime", "max-policy-bytes", "max-previous-key-bytes",
			"max-previous-certificate-bytes", "max-proof-bytes", "max-proof-header-bytes"); err != nil {
			return err
		}
	}
	return validateMTCDistributionOptions(ctx)
}
