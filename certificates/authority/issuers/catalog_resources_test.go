// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package issuers

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
)

func TestCatalogResourceOwnership(t *testing.T) {
	for _, earlyClose := range []bool{false, true} {
		f := single(t, ec(t))
		dir, cfg := f.init(t)
		store, err := registry.Open(dir, cfg)
		must(t, err)
		c, err := NewRetiredCatalog(store, []identity.PublicKey{})
		must(t, err)
		file, err := os.OpenFile(filepath.Join(t.TempDir(), "lease"), os.O_CREATE|os.O_RDWR, 0600)
		must(t, err)
		must(t, c.OwnResources(file))
		if err := c.OwnResources(file); !errors.Is(err, ErrConflict) {
			t.Fatal("duplicate transfer", err)
		}
		if earlyClose {
			must(t, file.Close())
		}
		for i := 0; i < 2; i++ {
			err := c.Close()
			if earlyClose {
				if !errors.Is(err, ErrClose) {
					t.Fatal("resource failure forgotten", err)
				}
			} else {
				must(t, err)
			}
		}
		// On Windows Stat may report ERROR_INVALID_HANDLE for a closed file.
		// An empty but open lease would return EOF instead of ErrClosed.
		if _, err := file.Read(make([]byte, 1)); !errors.Is(err, os.ErrClosed) {
			t.Fatal("resource leaked", err)
		}
		if err := c.OwnResources(file); !errors.Is(err, ErrConflict) {
			t.Fatal("closed owner reused", err)
		}
		must(t, store.Close())
	}
}
