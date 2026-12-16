// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"flag"
	"testing"
	"time"

	"github.com/urfave/cli"
)

func TestSLHLifecycleWithinWindow(t *testing.T) {
	now := time.Now()
	for _, test := range []struct {
		name      string
		expiresIn string
		notAfter  time.Time
		want      bool
		wantError bool
	}{
		{name: "renew-too-early", expiresIn: "1h",
			notAfter: now.Add(24 * time.Hour)},
		{name: "renew-due", expiresIn: "1h",
			notAfter: now.Add(30 * time.Minute), want: true},
		{name: "invalid-window", expiresIn: "0s",
			notAfter: now.Add(24 * time.Hour), wantError: true},
		{name: "window-exceeds-validity", expiresIn: "72h",
			notAfter: now.Add(24 * time.Hour), wantError: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			set := flag.NewFlagSet("slh-window", flag.ContinueOnError)
			set.String("expires-in", "", "")
			if err := set.Set("expires-in", test.expiresIn); err != nil {
				t.Fatal(err)
			}
			ctx := cli.NewContext(cli.NewApp(), set, nil)
			got, err := slhLifecycleWithinWindow(ctx, now.Add(-24*time.Hour),
				test.notAfter, "renewed")
			if (err != nil) != test.wantError || got != test.want {
				t.Fatalf("within window = %t, err = %v", got, err)
			}
		})
	}
}
