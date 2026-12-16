// Copyright 2026 BorealCryptosystems. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package godebug supplies the TLS switches used by the copied Go engine.
// It does not publish runtime metrics.
package godebug

import (
	"os"
	"strings"
)

type Setting struct {
	name string
}

func New(name string) *Setting {
	return &Setting{name: name}
}

func (s *Setting) Value() string {
	var value string
	for _, item := range strings.Split(os.Getenv("GODEBUG"), ",") {
		name, current, ok := strings.Cut(item, "=")
		if ok && name == s.name {
			value = current
		}
	}
	return value
}

func (s *Setting) IncNonDefault() {}
