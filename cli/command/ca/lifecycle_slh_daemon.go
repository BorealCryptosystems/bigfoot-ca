// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"errors"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/urfave/cli"
)

var errCertificateDaemonStopped = errors.New("certificate daemon stopped; inspect the durable result and local files before restarting")

var errSLHRekeyRecovery = errors.New("rekey interrupted after key preparation, check the protected key and certificate before retrying")

func slhDaemonSchedule(ctx *cli.Context, certPath, periodFlag string,
	maxBytes int64,
) (time.Duration, time.Duration, time.Duration, error) {
	expiresIn, err := slhDaemonDuration(ctx, "expires-in")
	if err != nil {
		return 0, 0, 0, err
	}
	period, err := slhDaemonDuration(ctx, periodFlag)
	if err != nil {
		return 0, 0, 0, err
	}
	if expiresIn > 0 && period > 0 {
		return 0, 0, 0, errors.New("--expires-in and --" + periodFlag + " cannot be combined")
	}
	next, err := slhNextDaemonDuration(certPath, maxBytes, expiresIn, period)
	return next, expiresIn, period, err
}

func slhDaemonDuration(ctx *cli.Context, flagName string) (time.Duration, error) {
	value := ctx.String(flagName)
	if value == "" {
		if ctx.IsSet(flagName) {
			return 0, errors.New("--" + flagName + " requires a positive duration")
		}
		return 0, nil
	}
	duration, err := time.ParseDuration(value)
	if err != nil || duration <= 0 {
		return 0, errors.New("--" + flagName + " requires a positive duration")
	}
	return duration, nil
}

func slhNextDaemonDuration(certPath string, maxBytes int64,
	expiresIn, period time.Duration,
) (time.Duration, error) {
	_, leaf, selected, err := slhLifecycleInput(certPath, maxBytes)
	if err != nil {
		return 0, err
	}
	if !selected {
		return 0, errors.New("daemon certificate is not an SLH chain")
	}
	metadata, err := leaf.Metadata()
	if err != nil {
		return 0, err
	}
	validity := metadata.NotAfter.Sub(metadata.NotBefore)
	if validity <= 0 || period >= validity || expiresIn >= validity {
		return 0, errors.New("daemon period must be shorter than certificate validity")
	}
	return nextRenewDuration(metadata, expiresIn, period), nil
}

func slhRenewDaemon(ctx *cli.Context, certPath, keyPath string,
	maxBytes int64, afterRenew func() error,
) error {
	next, expiresIn, period, err := slhDaemonSchedule(ctx, certPath,
		"renew-period", maxBytes)
	if err != nil {
		return err
	}
	if err := ctx.Set("force", "true"); err != nil {
		return err
	}
	output := ctx.String("out")
	if output == "" {
		output = certPath
	}
	currentCert := certPath
	return runSLHDaemon(context.Background(), next, func() (time.Duration, error) {
		if err := slhRenewOnce(ctx, currentCert, keyPath, maxBytes,
			func() error { return nil }); err != nil {
			return 0, err
		}
		currentCert = output
		following, err := slhNextDaemonDuration(currentCert, maxBytes,
			expiresIn, period)
		if err != nil {
			return 0, err
		}
		return following, afterRenew()
	})
}

func slhRekeyDaemon(ctx *cli.Context, certPath, keyPath string,
	maxBytes int64, afterRekey func() error,
) error {
	if ctx.String("private-key") != "" || ctx.String("kms") != "" {
		return errors.New("SLH rekey daemon cannot use a supplied key or KMS")
	}
	next, expiresIn, period, err := slhDaemonSchedule(ctx, certPath,
		"rekey-period", maxBytes)
	if err != nil {
		return err
	}
	if err := ctx.Set("force", "true"); err != nil {
		return err
	}
	outCert := ctx.String("out-cert")
	if outCert == "" {
		outCert = certPath
	}
	outKey := ctx.String("out-key")
	if outKey == "" {
		outKey = keyPath
	}
	currentCert := certPath
	currentKey := keyPath
	return runSLHDaemon(context.Background(), next, func() (time.Duration, error) {
		if err := slhRekeyOnce(ctx, currentCert, currentKey, maxBytes,
			func() error { return nil }); err != nil {
			return 0, err
		}
		currentCert = outCert
		currentKey = outKey
		following, err := slhNextDaemonDuration(currentCert, maxBytes,
			expiresIn, period)
		if err != nil {
			return 0, err
		}
		return following, afterRekey()
	})
}

func runSLHDaemon(ctx context.Context, next time.Duration,
	operation func() (time.Duration, error),
) error {
	if ctx == nil {
		ctx = context.Background()
	}
	infoLog := log.New(os.Stdout, "INFO: ", log.LstdFlags)
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(signals)
	infoLog.Printf("first renewal in %s", next.Round(time.Second))
	for {
		timer := time.NewTimer(next)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			return nil
		case sig := <-signals:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			if sig == syscall.SIGINT || sig == syscall.SIGTERM {
				return nil
			}
		case <-timer.C:
		}
		following, err := operation()
		if err != nil {
			// A request, installation or reload may have completed despite its
			// error. Preserve the cause and stop without another operation.
			return errors.Join(errCertificateDaemonStopped, err)
		}
		next = following
		infoLog.Printf("next renewal in %s", next.Round(time.Second))
	}
}
