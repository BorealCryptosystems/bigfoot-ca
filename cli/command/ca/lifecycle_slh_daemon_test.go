// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"errors"
	"flag"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/urfave/cli"
)

func TestSLHDaemonDuration(t *testing.T) {
	tests := []struct {
		name    string
		value   string
		want    time.Duration
		invalid bool
	}{
		{name: "unset"},
		{name: "valid", value: "2h", want: 2 * time.Hour},
		{name: "zero", value: "0s", invalid: true},
		{name: "negative", value: "-1s", invalid: true},
		{name: "malformed", value: "soon", invalid: true},
		{name: "empty", value: " ", invalid: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			set := flag.NewFlagSet("slh-daemon", flag.ContinueOnError)
			set.String("renew-period", "", "")
			if test.name != "unset" {
				if err := set.Set("renew-period", test.value); err != nil {
					t.Fatal(err)
				}
			}
			got, err := slhDaemonDuration(
				cli.NewContext(cli.NewApp(), set, nil), "renew-period")
			if test.invalid {
				if err == nil || !strings.Contains(err.Error(), "positive duration") {
					t.Fatalf("invalid duration accepted: %v", err)
				}
				return
			}
			if err != nil || got != test.want {
				t.Fatalf("duration = %s, err = %v", got, err)
			}
		})
	}
}

func TestRunSLHDaemonStopsOnUncertainRekey(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	calls := 0
	err := runSLHDaemon(ctx, 0, func() (time.Duration, error) {
		calls++
		cancel()
		return 0, errors.Join(errSLHRekeyRecovery, context.Canceled)
	})
	if !errors.Is(err, errSLHRekeyRecovery) || calls != 1 {
		t.Fatalf("expected recovery without retry, got %v after %d calls", err, calls)
	}
}

// These are scheduler unit tests, not substitutes for a CA or signer.
// Cancellation bounds the old implementation without waiting for its retry.
func TestRunSLHDaemonStopsOnEveryError(t *testing.T) {
	for _, failure := range []error{io.ErrUnexpectedEOF, context.Canceled, errors.New("certificate installation failed"), errors.New("service reload failed")} {
		t.Run(failure.Error(), func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			calls := 0
			err := runSLHDaemon(ctx, 0, func() (time.Duration, error) {
				calls++
				cancel()
				return time.Hour, failure
			})
			if !errors.Is(err, failure) || calls != 1 {
				t.Fatalf("operation error lost or repeated: error=%v calls=%d", err, calls)
			}
		})
	}
}

func TestRunSLHDaemonStopsAfterIteration(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	iterations := 0
	done := make(chan error, 1)
	go func() {
		done <- runSLHDaemon(ctx, 0, func() (time.Duration, error) {
			iterations++
			cancel()
			return time.Hour, nil
		})
	}()
	select {
	case err := <-done:
		if err != nil || iterations != 1 {
			t.Fatalf("daemon stopped with %d iterations: %v", iterations, err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("daemon did not stop after cancellation")
	}
}

func TestRunSLHDaemonSchedulesSuccessfulCycles(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	calls := 0
	err := runSLHDaemon(ctx, 0, func() (time.Duration, error) {
		calls++
		if calls == 1 {
			return time.Nanosecond, nil
		}
		cancel()
		return time.Hour, nil
	})
	if err != nil || calls != 2 {
		t.Fatalf("successful cycles were not scheduled: error=%v calls=%d", err, calls)
	}
}
