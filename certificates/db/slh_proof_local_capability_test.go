// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/smallstep/nosql/database"
)

// This view delegates all DB operations to the real store while deliberately
// withholding its additional capabilities. It does not simulate storage.
type slhProofCapabilityHidden struct{ database.DB }

func TestSLHProofLocalCapability(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			value, err := New(&Config{Type: driver, DataSource: filepath.Join(t.TempDir(), "authority")})
			if err != nil {
				t.Fatal(err)
			}
			owner := value.(*DB)
			original := owner.DB
			t.Cleanup(func() {
				if err := owner.Shutdown(); err != nil {
					t.Error(err)
				}
			})
			defer func() { owner.DB = original }()
			owner.DB = slhProofCapabilityHidden{original}
			if _, err := NewLocalSLHProofReplayStore(owner, driver); err == nil {
				t.Fatal("reservation accepted an undeclared capability")
			}
			if err := owner.EnableSLHProofCertificateIndex(); err == nil {
				t.Fatal("index accepted an undeclared capability")
			}
			owner.DB = original
			if _, err := NewLocalSLHProofReplayStore(owner, strings.ToUpper(driver)); err != nil {
				t.Fatal(err)
			}
			foreign := "bbolt"
			if driver == "bbolt" {
				foreign = "badgerv2"
			}
			if _, err := NewLocalSLHProofReplayStore(owner, foreign); err == nil {
				t.Fatal("foreign driver configuration accepted")
			}
			if err := owner.EnableSLHProofCertificateIndex(); err != nil {
				t.Fatal(err)
			}
			owner.DB = slhProofCapabilityHidden{original}
			if err := owner.EnableSLHProofHandles(); err == nil {
				t.Fatal("handles accepted an undeclared capability")
			}
			owner.DB = original
			if err := owner.EnableSLHProofHandles(); err != nil {
				t.Fatal(err)
			}
		})
	}
}
