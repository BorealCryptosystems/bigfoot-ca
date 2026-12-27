// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package crl

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"runtime"
	"strconv"
	"time"
	"unicode"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/command"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/fileutil"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/step"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/flags"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils/cautils"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

func regenerateCommand() cli.Command {
	cfg := flags.CaConfig
	cfg.Value = ""
	cfg.EnvVar = step.IgnoreEnvVar
	cfg.Usage = "Explicit path to the stopped CA configuration"
	return cli.Command{Name: "regenerate", Usage: "publish one CRL on a stopped local CA", Action: command.ActionFunc(regenerateAction),
		UsageText:   "bigfoot crl regenerate --ca-config <path> --issuer-sha256 <hex> [--password-file <path>] [--json]",
		Description: "Stop every writer and verify the last publication before running. Only exclusive local stores are supported. No new authority, issuer, signer or distribution point is created.",
		Flags: []cli.Flag{
			cfg,
			flags.PasswordFile,
			cli.StringFlag{Name: "issuer-sha256", Usage: "Pinned SHA-256 of the existing issuer certificate DER"},
			cli.BoolFlag{Name: "json", Usage: "Print the confirmed publication as JSON"},
		},
	}
}

func regenerateAction(ctx *cli.Context) error {
	if ctx.NArg() != 0 || !ctx.IsSet("ca-config") || ctx.String("issuer-sha256") == "" {
		return errors.New("supply --ca-config and --issuer-sha256")
	}
	cfg, err := config.LoadConfiguration(ctx.String("ca-config"))
	if err != nil {
		return errors.New("authority configuration unavailable")
	}
	var password []byte
	if path := ctx.String("password-file"); path != "" {
		file, err := fileutil.OpenRegularReadOnly(path)
		if err != nil {
			return errors.New("issuer password file unavailable")
		}
		info, statErr := file.Stat()
		const maxPassword = 64 << 10
		password, err = io.ReadAll(io.LimitReader(file, maxPassword+1))
		defer clear(password[:cap(password)])
		if closeErr := file.Close(); err != nil || closeErr != nil || statErr != nil || len(password) > maxPassword || runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
			return errors.New("invalid or non-private issuer password file")
		}
		password = bytes.TrimRightFunc(password, unicode.IsSpace)
		if len(password) == 0 {
			return errors.New("empty issuer password")
		}
	}
	number, err := ca.RegenerateLocalCRL(cfg, ctx.String("issuer-sha256"), password)
	if err != nil {
		return err
	}
	if ctx.Bool("json") {
		err = json.NewEncoder(ctx.App.Writer).Encode(struct {
			State  string `json:"state"`
			Issuer string `json:"issuerSHA256"`
			Number string `json:"number"`
		}{
			State:  "PUBLISHED",
			Issuer: ctx.String("issuer-sha256"),
			Number: strconv.FormatInt(number, 10),
		})
	} else {
		_, err = fmt.Fprintf(ctx.App.Writer, "Published CRL %d.\n", number)
	}
	if err != nil {
		return errors.New("CRL published but output unavailable; inspect before repeating")
	}
	return nil
}

func readPublicationFile(path string) (raw []byte, err error) {
	file, err := fileutil.OpenRegularReadOnly(path)
	if err != nil {
		return nil, errors.New("CRL unavailable")
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	const max = 2 * composite.MaxCompositeCRLDERBytes
	raw, err = io.ReadAll(io.LimitReader(file, max+1))
	if err != nil || len(raw) == 0 || len(raw) > max {
		return nil, errors.New("invalid CRL size")
	}
	if bytes.HasPrefix(bytes.TrimSpace(raw), []byte("-----BEGIN X509 CRL-----")) {
		block, rest := pem.Decode(raw)
		if block == nil || block.Type != "X509 CRL" || len(bytes.TrimSpace(rest)) != 0 || len(block.Headers) != 0 {
			return nil, errors.New("expected one PEM CRL")
		}
		raw = block.Bytes
	}
	return raw, nil
}

func inspectPublication(ctx *cli.Context) error {
	if ctx.Bool("insecure") || ctx.Bool("from") || ctx.String("ca") == "" || ctx.String("target-chain") == "" || ctx.IsSet("roots") ||
		(ctx.String("format") != "json" && ctx.String("format") != "text") {
		return errors.New("verified publication requires --target-chain, --ca and text or json output")
	}
	remote := ctx.IsSet("ca-url") && ctx.String("ca-url") != ""
	qualified := ctx.IsSet("crl-url")
	if qualified && (ctx.IsSet("ca-url") || ctx.NArg() != 0 || cautils.TransportFlagsSet(ctx)) {
		return errors.New("--crl-url selects a public publication URL without --ca-url, a file or client identity flags")
	}
	if !remote && !qualified && (ctx.NArg() != 1 || ctx.IsSet("ca-url") || cautils.TransportFlagsSet(ctx) || ctx.IsSet("root")) {
		return errors.New("supply one local CRL, or --ca-url and --root")
	}
	target, err := cautils.ReadRevocationTarget(ctx.String("target-chain"), ctx.String("ca"))
	if err != nil {
		return err
	}
	floor, ok := new(big.Int).SetString(ctx.String("minimum-number"), 10)
	if !ok || floor.Sign() < 0 || floor.BitLen() > 159 {
		return errors.New("invalid minimum CRL number")
	}
	var raw []byte
	var result *composite.Publication
	if qualified {
		client, e := cautils.NewCRLPublicationClient(ctx.String("crl-url"), ctx.String("root"), target)
		if e != nil {
			return e
		}
		defer client.CloseIdleConnections()
		request, stop := cautils.AdminCommandContext()
		defer stop()
		result, err = client.CheckCRLPublicationWithContext(request, target, floor)
	} else if remote {
		endpoint := ctx.String("ca-url")
		if ctx.NArg() != 0 || ctx.String("root") == "" {
			return errors.New("select one API and --root without a local file")
		}
		client, e := cautils.NewOnlineClient(ctx, endpoint, ca.WithRootFile(ctx.String("root")))
		if e != nil {
			return e
		}
		defer client.CloseIdleConnections()
		requestCtx, stop := cautils.AdminCommandContext()
		defer stop()
		raw, err = client.CRLWithContext(requestCtx)
		if requestCtx.Err() != nil {
			return requestCtx.Err()
		}
	} else {
		raw, err = readPublicationFile(ctx.Args().First())
	}
	if err != nil {
		return errors.Join(errors.New("CRL unavailable"), err)
	}
	if !qualified {
		result, err = target.CheckPublication(raw, time.Now(), floor)
		if err != nil {
			return errors.New("unverified, stale, rolled back or out-of-scope CRL")
		}
	}
	if ctx.String("format") == "json" {
		return json.NewEncoder(ctx.App.Writer).Encode(struct {
			Issuer string `json:"issuerSHA256"`
			Serial string `json:"serial"`
			*composite.Publication
		}{target.IssuerSHA256(), target.Serial(), result})
	}
	_, err = fmt.Fprintf(ctx.App.Writer, "Verified issuer %s, CRL %s, serial %s present %t. Absence only describes this list.\n", target.IssuerSHA256(), result.Number, target.Serial(), result.Present)
	return err
}
