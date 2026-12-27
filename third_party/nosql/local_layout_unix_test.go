//go:build !windows

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

func TestLocalStoreInspectionLinks(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			if _, err := nosql.CanonicalLocalDriver(driver); err != nil {
				return
			}
			base, primary, values := layoutFixture(t, driver)
			link := filepath.Join(base, "primary-link")
			if err := os.Symlink(primary, link); err != nil {
				t.Fatal(err)
			}
			got, err := nosql.InspectLocalStore(driver, link, values)
			want, statErr := os.Stat(primary)
			if err != nil || statErr != nil || !os.SameFile(got, want) {
				t.Fatal("controlled primary link rejected")
			}
			if driver == "bbolt" {
				return
			}
			manifest := filepath.Join(primary, "MANIFEST")
			saved := manifest + ".saved"
			if err := os.Rename(manifest, saved); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(saved, manifest); err != nil {
				t.Fatal(err)
			}
			if _, err := nosql.InspectLocalStore(driver, primary, values); !errors.Is(err, database.ErrInvalidStoreLayout) {
				t.Fatal("manifest symlink accepted")
			}
			if err := os.Remove(manifest); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(saved, manifest); err != nil {
				t.Fatal(err)
			}
			valueLink := filepath.Join(base, "values-link")
			if err := os.Symlink(values, valueLink); err != nil {
				t.Fatal(err)
			}
			if _, err := nosql.InspectLocalStore(driver, primary, valueLink); !errors.Is(err, database.ErrInvalidStoreLayout) {
				t.Fatal("value directory symlink accepted")
			}
		})
	}
}
