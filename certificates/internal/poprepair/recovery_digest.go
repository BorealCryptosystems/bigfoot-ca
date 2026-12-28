// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package poprepair

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/maintenancecli"
	"github.com/smallstep/nosql"
)

// RecoveryDigest binds an independently reconciled cold copy to its
// authority identity, issuer profile and driver. There is no live-store
// snapshot guarantee. The operator must stop all processes first.
func RecoveryDigest(c *config.Config) (string, error) {
	if c == nil || c.AuthorityConfig == nil || c.DB == nil ||
		c.DB.ValueDir != "" || !filepath.IsAbs(c.DB.DataSource) || c.MTC != nil || c.RAOperations != nil {
		return "", errors.New("recovery requires one absolute local authority database")
	}
	canonical, err := nosql.CanonicalLocalDriver(c.DB.Type)
	if err != nil || canonical != c.DB.Type {
		return "", errors.New("recovery requires a canonical local database driver")
	}
	path := c.DB.DataSource
	parent, err := maintenancecli.PrivateOutputParent(path)
	if err != nil {
		return "", errors.New("recovery requires a private data directory")
	}
	files, err := inventory(path)
	if err != nil || len(files) == 0 {
		return "", errors.New("cannot inspect recovery source")
	}
	again, err := inventory(path)
	if err != nil || !slices.Equal(files, again) || !maintenancecli.SamePrivateOutputParent(path, parent) {
		return "", errors.New("recovery source changed")
	}
	h := sha256.New()
	encoder := json.NewEncoder(h)
	if err := encoder.Encode([]string{"bigfoot/cold-restoration/v1", c.DB.Type, c.AuthorityConfig.AuthorityID, c.AuthorityConfig.X509Profile}); err != nil {
		return "", err
	}
	for _, f := range files {
		if err := encoder.Encode(f); err != nil {
			return "", err
		}
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}
