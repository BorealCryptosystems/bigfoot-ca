// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"crypto/sha256"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/smallstep/nosql"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
)

// WithLocalStoreInitialization permits one bootstrap of a reserved, empty
// embedded store. Never use this option on restart, reload or recovery.
func WithLocalStoreInitialization(enable bool) Option {
	return func(o *options) { o.initializeLocalStore = enable }
}

func (o *options) initializingLocalStore() bool {
	return o.initializeLocalStore || o.initializeKEMStore
}

func validateLocalBootstrap(cfg *config.Config, o *options) error {
	if !o.initializingLocalStore() {
		return nil
	}
	if o.initializeLocalStore && o.initializeKEMStore {
		return errors.New("select a single local store initialization option")
	}
	if o.initializeKEMStore && cfg.ACMEPoP == nil {
		return errors.New("KEM initialization requires a new local ACME PoP authority")
	}
	if cfg.DB == nil || isSQLAuthorityStore(cfg.DB) || cfg.RAOperations != nil ||
		(cfg.AuthorityConfig != nil && cfg.AuthorityConfig.RevocationOnlyIssuerSHA256 != "") {
		return errors.New("local initialization requires a new embedded authority without RA operations or issuer retirement")
	}
	return nil
}

// An explicit authority identifier survives a planned issuer change.
// A standalone CA without one is scoped to its original issuing certificate.
func bindLocalAuthority(cfg *config.Config, record *authorityRoleRecord) error {
	if cfg.AuthorityConfig != nil && cfg.AuthorityConfig.AuthorityID != "" {
		id := cfg.AuthorityConfig.AuthorityID
		if len(id) > 512 || strings.TrimSpace(id) != id {
			return errors.New("invalid local authority identifier")
		}
		record.CAID = []byte(id)
		return nil
	}
	if cfg.IntermediateCert == "" {
		return errors.New("local authority requires authority.authorityId or an issuing certificate")
	}
	file, err := os.Open(cfg.IntermediateCert)
	if err != nil {
		return errors.New("local authority certificate unavailable")
	}
	// Bound the public issuer bundle before PEM decoding.
	const maxBundleBytes = 1 << 20
	wire, err := io.ReadAll(io.LimitReader(file, maxBundleBytes+1))
	if closeErr := file.Close(); err != nil || closeErr != nil || len(wire) > maxBundleBytes {
		return errors.New("local authority certificate bundle unavailable or too large")
	}
	block, _ := pem.Decode(wire)
	if block == nil || block.Type != "CERTIFICATE" || len(block.Bytes) == 0 ||
		!bytes.HasPrefix(bytes.TrimSpace(wire), []byte("-----BEGIN CERTIFICATE-----")) {
		return errors.New("local authority requires a PEM issuing certificate or authority.authorityId")
	}
	digest := sha256.Sum256(block.Bytes)
	record.LocalIssuerHash = digest[:]
	return nil
}

func existingLocalStore(c *db.Config) (os.FileInfo, error) {
	missing := errors.New("local authority store absent or inaccessible; restore the initialized store")
	// The packaged service uses a controlled link from /etc to its state volume.
	info, err := os.Stat(c.DataSource)
	if err != nil {
		return nil, missing
	}
	switch strings.ToLower(c.Type) {
	case nosql.BBoltDriver:
		if !info.Mode().IsRegular() || info.Size() == 0 {
			return nil, missing
		}
	case nosql.BadgerDriver, nosql.BadgerV1Driver, nosql.BadgerV2Driver:
		if !info.IsDir() {
			return nil, missing
		}
		manifest, err := os.Lstat(filepath.Join(c.DataSource, "MANIFEST"))
		if err != nil || !manifest.Mode().IsRegular() || manifest.Size() == 0 {
			return nil, missing
		}
		if c.ValueDir != "" {
			values, err := os.Lstat(c.ValueDir)
			if err != nil || !values.IsDir() {
				return nil, missing
			}
		}
	default:
		return nil, errors.New("unsupported local authority database")
	}
	return info, nil
}

func openRoleStore(c *db.Config, initialize bool) (*db.DB, error) {
	if initialize || isSQLAuthorityStore(c) {
		return db.OpenForRole(c)
	}
	before, err := existingLocalStore(c)
	if err != nil {
		return nil, err
	}
	store, err := db.OpenForRole(c)
	if err != nil {
		return nil, err
	}
	after, err := existingLocalStore(c)
	if err != nil || !os.SameFile(before, after) {
		return nil, errors.Join(errors.New("local authority store changed during open"), store.Shutdown())
	}
	return store, nil
}

// NewOfflineAuthority opens the CLI's configured authority without starting
// listeners. Local operations use the same validated handle as the role check.
// The caller owns the returned authority and its database.
func NewOfflineAuthority(cfg *config.Config) (*authority.Authority, error) {
	if cfg == nil {
		return nil, errors.New("offline authority configuration required")
	}
	if cfg.DB == nil || isSQLAuthorityStore(cfg.DB) {
		return authority.New(cfg)
	}
	store, err := openRoleStore(cfg.DB, false)
	if err != nil {
		return nil, err
	}
	if err := ensureAuthorityRole(store, cfg, &options{}); err != nil {
		return nil, errors.Join(err, store.Shutdown())
	}
	auth, err := authority.New(cfg, authority.WithDatabase(store))
	if err != nil {
		return nil, errors.Join(err, store.Shutdown())
	}
	return auth, nil
}
