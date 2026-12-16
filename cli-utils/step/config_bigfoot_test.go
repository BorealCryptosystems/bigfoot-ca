// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package step

import (
	"path/filepath"
	"testing"
)

func TestBigfootBasePath(t *testing.T) {
	if PathEnv != "BIGFOOTPATH" {
		t.Fatalf("path environment variable = %q", PathEnv)
	}
	home := t.TempDir()
	if got, want := basePath(home, ""), filepath.Join(home, ".bigfoot"); got != want {
		t.Fatalf("default path = %q, want %q", got, want)
	}
	configured := filepath.Join(t.TempDir(), "custom")
	if got := basePath(home, configured); got != configured {
		t.Fatalf("configured path = %q, want %q", got, configured)
	}
}
