// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"errors"
	"strconv"
	"strings"

	"github.com/urfave/cli"
)

func slhAfterLifecycle(ctx *cli.Context, maxBytes int64) (func() error, error) {
	if ctx.IsSet("pid") && ctx.IsSet("pid-file") {
		return nil, errors.New("--pid and --pid-file are mutually exclusive")
	}
	pid := ctx.Int("pid")
	if ctx.IsSet("pid") && pid <= 0 {
		return nil, errors.New("--pid must be positive")
	}
	if path := ctx.String("pid-file"); path != "" {
		encoded, err := slhReadLimited(path, maxBytes)
		if err != nil {
			return nil, err
		}
		pid, err = strconv.Atoi(strings.TrimSpace(string(encoded)))
		if err != nil || pid <= 0 {
			return nil, errors.New("--pid-file must contain a positive process ID")
		}
	}
	signal := ctx.Int("signal")
	if ctx.IsSet("signal") && signal <= 0 {
		return nil, errors.New("--signal must be positive")
	}
	return getAfterRenewFunc(pid, signal, ctx.String("exec")), nil
}
