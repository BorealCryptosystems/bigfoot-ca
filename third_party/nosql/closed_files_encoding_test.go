// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql_test

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

func TestClosedStoreEncodingRefusals(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			parent := t.TempDir()
			for _, limits := range []database.ClosedFileLimits{
				{MaxFiles: 1, MaxBytes: 1, SingleFileName: "data", Encoding: 255},
				{MaxFiles: 1, MaxBytes: 1, SingleFileName: strings.Repeat("a", 1008), Encoding: database.ClosedFileSchemaV1},
			} {
				err := nosql.CopyClosedFiles(t.Context(), driver, filepath.Join(parent, "absent"), filepath.Join(parent, "target"), limits, io.Discard)
				if _, omitted := nosql.DriverScope(driver); omitted != nil {
					if !errors.Is(err, database.ErrOpNotSupported) {
						t.Fatal("omitted driver accepted", err)
					}
				} else if !errors.Is(err, database.ErrInvalidSnapshot) || errors.Is(err, os.ErrNotExist) {
					t.Fatal("invalid encoding was not refused before file access", err)
				}
			}
			files, err := os.ReadDir(parent)
			if err != nil || len(files) != 0 {
				t.Fatal("refused encoding changed disk", err)
			}
		})
	}
}
