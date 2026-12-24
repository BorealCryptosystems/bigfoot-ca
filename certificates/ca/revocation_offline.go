// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"os"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

// openRevocationStore never creates a schema or calls the CA constructor.
// In particular it never starts publication merely to read the status.
func openRevocationStore(cfg *config.Config) (*db.DB, error) {
	if cfg == nil || cfg.DB == nil || cfg.AuthorityConfig == nil || cfg.MTC != nil || cfg.SkipValidation {
		return nil, errors.New("an initialized X.509 authority is required")
	}
	if err := cfg.Validate(); err != nil {
		return nil, errors.New("invalid X.509 authority configuration")
	}
	role, err := configuredAuthorityRole(cfg, &options{})
	if err != nil {
		return nil, err
	}
	role.Version = 3
	expected, err := json.Marshal(role)
	if err != nil {
		return nil, err
	}
	store, err := openRoleStore(cfg.DB, false)
	if err != nil {
		return nil, errors.New("existing authority store unavailable or busy")
	}
	if err := checkSLHIndexAuditRoleAndMarker(store, expected); err != nil {
		return nil, errors.Join(err, store.Shutdown())
	}
	return store, nil
}

func revocationBundle(path string) (chain []*x509.Certificate, err error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, errors.New("issuer or root unavailable")
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("expected a regular certificate bundle")
	}
	raw, err := io.ReadAll(io.LimitReader(file, composite.MaxTransportPEMBundleBytes+1))
	if err != nil || len(raw) > composite.MaxTransportPEMBundleBytes {
		return nil, errors.New("invalid certificate bundle size")
	}
	chain, err = pemutil.ParseCertificateBundle(raw)
	if err != nil || len(chain) == 0 || len(chain) > composite.MaxTransportCertificates {
		return nil, errors.New("invalid issuer or root bundle")
	}
	return chain, nil
}

// RevocationStatusOffline inspects the configured store without loading
// private keys. Stop all writers before opening a local service database.
func RevocationStatusOffline(cfg *config.Config, q authority.RevocationQuery) (result *authority.RevocationReport, err error) {
	if q.Validate() != nil {
		return nil, errors.New("invalid revocation query")
	}
	store, err := openRevocationStore(cfg)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, store.Shutdown()) }()
	id := cfg.AuthorityConfig.AuthorityID
	if id == "" {
		id = "00000000-0000-0000-0000-000000000000"
	}
	issuers, err := revocationBundle(cfg.IntermediateCert)
	if err != nil {
		return nil, err
	}
	var roots []*x509.Certificate
	for _, file := range cfg.Root {
		bundle, err := revocationBundle(file)
		if err != nil || len(roots)+len(bundle) > composite.MaxTransportCertificates {
			return nil, errors.New("invalid root set")
		}
		roots = append(roots, bundle...)
	}
	return authority.ReadRevocationStatus(store, q, id, issuers, roots, cfg.CRL.IsEnabled())
}

// RegenerateLocalCRL publishes one CRL using an exclusively held local store.
// The signed predecessor and operator pin must identify the same issuer.
func RegenerateLocalCRL(cfg *config.Config, issuerSHA256 string, password []byte) (number int64, err error) {
	if cfg == nil || cfg.DB == nil || isSQLAuthorityStore(cfg.DB) || !cfg.CRL.IsEnabled() || len(issuerSHA256) != 64 {
		return 0, errors.New("local CRL generation requires an exclusive store and issuer pin")
	}
	store, err := openRevocationStore(cfg)
	if err != nil {
		return 0, err
	}
	defer func() { err = errors.Join(err, store.Shutdown()) }()
	if err := ensureExistingLocalAuthorityTables(store, false); err != nil {
		return 0, err
	}
	prior, err := store.ReadClassicCRLBounded()
	if err != nil || prior == nil || prior.Number < 0 {
		return 0, errors.New("existing CRL unavailable")
	}
	if err := authority.RegenerateStoredCRL(cfg, store, prior, issuerSHA256, password); err != nil {
		return 0, err
	}
	current, err := store.ReadClassicCRLBounded()
	if err != nil || current == nil || current.Number != prior.Number+1 || !current.ExpiresAt.After(time.Now()) {
		return 0, errors.New("CRL publication unconfirmed")
	}
	return current.Number, nil
}
