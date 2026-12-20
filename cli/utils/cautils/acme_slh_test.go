// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package cautils

import (
	"strings"
	"testing"
)

func TestSLHACMEToken(t *testing.T) {
	for _, valid := range []string{strings.Repeat("a", 22), strings.Repeat("_", 255), "h90Q3aSfzZQjdv8IVTQ7-w"} {
		if !validSLHACMEToken(valid) {
			t.Fatal("valid HTTP-01 token rejected")
		}
	}
	prefix := strings.Repeat("a", 22)
	for _, bad := range []string{"", prefix[:21], strings.Repeat("b", 256), "../" + prefix, prefix + "\\file", prefix + "=", prefix + "\n", prefix + "\x00", prefix + "%2f", prefix + "☃"} {
		if validSLHACMEToken(bad) {
			t.Fatal("invalid HTTP-01 token accepted")
		}
	}
}
