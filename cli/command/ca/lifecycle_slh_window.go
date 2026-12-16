// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"errors"
	"math/rand"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/ui"
	"github.com/urfave/cli"
)

func slhLifecycleWithinWindow(ctx *cli.Context, notBefore, notAfter time.Time,
	action string,
) (bool, error) {
	if ctx.Bool("daemon") || !ctx.IsSet("expires-in") {
		return true, nil
	}
	expiresIn, err := slhDaemonDuration(ctx, "expires-in")
	if err != nil {
		return false, err
	}
	if expiresIn > notAfter.Sub(notBefore) {
		return false, errors.New("--expires-in exceeds certificate validity")
	}
	jitterBound := expiresIn / 20
	var jitter time.Duration
	if jitterBound > 0 {
		// This scheduling jitter follows Step-CA; it is not used for cryptography.
		jitter = time.Duration(rand.Int63n(int64(jitterBound)))
	}
	remaining := time.Until(notAfter)
	if remaining > expiresIn+jitter {
		ui.Printf("certificate not %s: expires in %s\n",
			action, remaining.Round(time.Second))
		return false, nil
	}
	return true, nil
}
