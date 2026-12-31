// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"crypto/sha256"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"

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
	if cfg.DB == nil || cfg.RAOperations != nil ||
		(cfg.AuthorityConfig != nil && cfg.AuthorityConfig.RevocationOnlyIssuerSHA256 != "") {
		return errors.New("local initialization requires a new embedded authority without RA operations or issuer retirement")
	}
	scope, err := nosql.DriverScope(cfg.DB.Type)
	if err != nil {
		return fmt.Errorf("local initialization requires an available embedded store: %w", err)
	}
	if scope != database.ExclusiveFileTransactions {
		return errors.New("local initialization requires an embedded store")
	}
	return nil
}

// An explicit authority identifier survives a planned issuer change.
// A standalone CA without one is scoped to its original issuing certificate.
func bindLocalAuthority(cfg *config.Config, record *authorityRoleRecord) error {
	if cfg.AuthorityConfig != nil && cfg.AuthorityConfig.AuthorityID != "" {
		id := cfg.AuthorityConfig.AuthorityID
		if err := validateLocalID(id); err != nil {
			return err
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
	if c == nil {
		return nil, errors.New("local authority store configuration required")
	}
	info, err := nosql.InspectLocalStore(c.Type, c.DataSource, c.ValueDir)
	if err != nil {
		return nil, fmt.Errorf("local authority store absent or inaccessible; restore the initialized store: %w", err)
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
		return nil, errors.Join(errors.New("local authority store changed during open"), err, store.Shutdown())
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

func validateLocalID(id string) error {
	if len(id) > 512 || strings.TrimSpace(id) != id {
		return errors.New("invalid local authority identifier")
	}
	return nil
}
