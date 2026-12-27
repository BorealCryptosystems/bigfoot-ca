// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/smallstep/nosql"
)

func TestLocalStoreTopology(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			base := t.TempDir()
			target := func(name string) *db.Config { return &db.Config{Type: driver, DataSource: filepath.Join(base, name)} }
			authority := target("authority")
			mtc := &MTCConfig{ViewStore: target("view"), Lifecycle: &MTCLifecycleConfig{
				StateStore: target("state"), AnchorStore: target("anchor"),
			}}
			if driver == "badger" {
				mtc.ViewStore.Type = "BADGERV1"
			}
			if err := mtc.validateLocalStoreTopology(authority); err != nil {
				t.Fatal(err)
			}
			first, second, err := CanonicalMTCLocalStorePaths(authority)
			if err != nil || first != authority.DataSource || second != "" {
				t.Fatalf("canonical paths %q %q: %v", first, second, err)
			}
			mtc.Lifecycle.AnchorStore = mtc.ViewStore
			if err := mtc.validateLocalStoreTopology(authority); err == nil {
				t.Fatal("shared view/anchor target accepted")
			}
			mtc.Lifecycle.AnchorStore = target("anchor")
			oldType := mtc.ViewStore.Type
			mtc.ViewStore.Type = "unknown"
			if err := mtc.validateLocalStoreTopology(authority); err == nil {
				t.Fatal("unavailable view driver accepted")
			}
			mtc.ViewStore.Type = oldType
			if driver == "bbolt" {
				authority.ValueDir = filepath.Join(base, "values")
				if err := mtc.validateLocalStoreTopology(authority); err == nil {
					t.Fatal("single-file value directory accepted")
				}
				authority.ValueDir = ""
				opened, err := nosql.New(driver, authority.DataSource)
				if err != nil {
					t.Fatal(err)
				}
				if err := opened.Close(); err != nil {
					t.Fatal(err)
				}
				if err := os.Link(authority.DataSource, mtc.ViewStore.DataSource); err != nil {
					t.Fatal(err)
				}
				if err := mtc.validateLocalStoreTopology(authority); err == nil {
					t.Fatal("hard-linked stores accepted")
				}
			} else {
				authority.ValueDir = filepath.Join(base, "values")
				if err := mtc.validateLocalStoreTopology(authority); err != nil {
					t.Fatal(err)
				}
				_, second, err := CanonicalMTCLocalStorePaths(authority)
				if err != nil || second != authority.ValueDir {
					t.Fatal("separate value target lost")
				}
				mtc.ViewStore.ValueDir = authority.ValueDir
				if err := mtc.validateLocalStoreTopology(authority); err == nil {
					t.Fatal("shared values accepted")
				}
				mtc.ViewStore.ValueDir = ""
				if err := os.Mkdir(authority.DataSource, 0700); err != nil {
					t.Fatal(err)
				}
				mtc.ViewStore.DataSource = filepath.Join(authority.DataSource, "nested")
				if err := mtc.validateLocalStoreTopology(authority); err == nil {
					t.Fatal("nested store accepted")
				}
			}
		})
	}
}
