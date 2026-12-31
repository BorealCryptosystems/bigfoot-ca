//go:build windows || darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

// Every omitted engine must refuse the initial intent before creating a site.
func TestDriverProfile(t *testing.T) {
	for _, engine := range []Engine{Bolt, BadgerV1, BadgerV2, PostgreSQL, MySQL} {
		t.Run(string(engine), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "site")
			_, scopeErr := nosql.DriverScope(string(engine))
			site, err := Begin(path, engine, digest("plan"), digest("config"))
			if scopeErr == nil {
				if err != nil || site.Engine != engine {
					t.Fatal("compiled engine refused", err)
				}
				return
			}
			if !errors.Is(scopeErr, database.ErrOpNotSupported) || !errors.Is(err, database.ErrOpNotSupported) {
				t.Fatal("missing explicit refusal", scopeErr, err)
			}
			if _, err = os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("unavailable driver changed the site")
			}
			if db, err := nosql.New(string(engine), path); db != nil || !errors.Is(err, database.ErrOpNotSupported) {
				t.Fatal("unavailable driver opened")
			}
			if _, err = os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("unavailable driver created storage")
			}
		})
	}
}
