// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package registry owns a local X.509 issuance registry. The site is a
// private directory on a local filesystem under exclusive operator control.
// Its ancestors must not be writable by other principals. All participants,
// including offline tools, must honor the site lock. No local marker detects
// rollback of the entire site or a second copy on another volume.
package registry

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/google/uuid"
)

const (
	intentFile  = "init.json"
	bindingFile = "keys.json"
	sealedFile  = "initialized.json"
	configFile  = "registry.json"
	dataDir     = "store"
	schema      = 1
	role        = "x509"
)

// Site is the immutable initial intent. KeyPlan identifies an operator-approved
// key manifest or provider reference, not a private key. The configuration
// fingerprint excludes the generated UUID and the registry's own marker.
type Site struct {
	Authority     uuid.UUID
	Attempt       uuid.UUID
	Domain        uuid.UUID
	Engine        Engine
	Role          string
	Schema        uint32
	KeyPlan       Digest
	Configuration Digest
	Source        Digest
}

// Config is published only after the database has durably acknowledged its
// copy. The caller pins these values independently in its service configuration.
type Config struct {
	Site      Site
	CSR       Digest
	PublicKey Digest
	Epoch     uint64
	Revision  uint64
}

func (s Site) valid() bool {
	return validID(s.Authority) && validID(s.Attempt) && validID(s.Domain) && s.Authority != s.Attempt &&
		s.Authority != s.Domain && s.Attempt != s.Domain && s.Role == role && s.Schema == schema &&
		(s.Engine == Bolt || s.Engine == BadgerV1 || s.Engine == BadgerV2 || s.Engine == PostgreSQL || s.Engine == MySQL || s.Engine == Memory) && present(s.KeyPlan) && present(s.Configuration)
}

func (c Config) valid() bool {
	return c.Site.valid() && present(c.CSR) && present(c.PublicKey) && validCounter(c.Epoch) && validCounter(c.Revision)
}

func privateDir(dir string) bool {
	info, err := os.Lstat(dir)
	return err == nil && info.IsDir() && protected(dir, info)
}

func regular(path string) (*os.File, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrMissing
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > maxRecord {
		return nil, ErrStore
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, ErrStore
	}
	st, err := f.Stat()
	if err != nil || !os.SameFile(st, info) {
		f.Close()
		return nil, ErrStore
	}
	return f, nil
}

func metadata[T any](dir, file string) (T, error) {
	var v T
	f, err := regular(filepath.Join(dir, file))
	if err != nil {
		return v, err
	}
	b, err := io.ReadAll(io.LimitReader(f, maxRecord+1))
	closeErr := f.Close()
	if err != nil || closeErr != nil || canonical(b, &v) != nil {
		var empty T
		return empty, ErrStore
	}
	return v, nil
}

// Publish without replacing another attempt. The temporary inode contains
// only public references and is flushed before the atomic hard link.
// Preserve the uncertain outcome without returning a provider message,
// path, or serialized record. The phase is a constant owned by this package.
// Operators must reconcile the existing intent before taking further action.
func uncertainSite(phase string, cause error) error {
	var code syscall.Errno
	if errors.As(cause, &code) {
		return fmt.Errorf("%w: %s (system code %d)", ErrUncertain, phase, code)
	}
	return fmt.Errorf("%w: %s", ErrUncertain, phase)
}

func publish(dir, name string, value any) error {
	b, err := json.Marshal(value)
	if err != nil || len(b) > maxRecord {
		return ErrInvalid
	}
	f, err := os.CreateTemp(dir, ".registry-*")
	if err != nil {
		return ErrStore
	}
	temp := f.Name()
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); e != nil || err != nil {
		if cleanup := os.Remove(temp); cleanup != nil {
			return uncertainSite("marker rollback", cleanup)
		}
		return ErrStore
	}
	err = os.Link(temp, filepath.Join(dir, name))
	if cleanup := os.Remove(temp); cleanup != nil {
		return uncertainSite("marker cleanup", cleanup)
	}
	if syncErr := syncDirectory(dir); syncErr != nil {
		return uncertainSite("marker directory sync", syncErr)
	}
	if errors.Is(err, os.ErrExist) {
		return ErrConflict
	}
	if err != nil {
		return ErrStore
	}
	return nil
}

// Begin starts a new site without imported history. Invoke it under the local init
// permission, before requesting any key generation. Existing files, including
// an old configuration, disqualify the entire site. Never retry with a new
// attempt after an uncertain result. ReadIntent recovers the original ID.
func Begin(dir string, engine Engine, plan, configuration Digest) (Site, error) {
	return beginSite(dir, engine, plan, configuration, Digest{}, uuid.Nil)
}

func beginSite(dir string, engine Engine, plan, configuration, source Digest, authority uuid.UUID) (Site, error) {
	var empty Site
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || !present(plan) || !present(configuration) ||
		(engine != Bolt && engine != BadgerV1 && engine != BadgerV2 && engine != PostgreSQL && engine != MySQL) ||
		(present(source) && (engine == PostgreSQL || engine == MySQL)) {
		return empty, ErrInvalid
	}
	if err := makeSite(dir); err != nil {
		if !errors.Is(err, os.ErrExist) || !privateDir(dir) {
			return empty, ErrConflict
		}
	} else if syncErr := syncDirectory(filepath.Dir(dir)); syncErr != nil {
		return empty, uncertainSite("site parent sync", syncErr)
	}
	f, err := os.Open(dir)
	if err != nil {
		return empty, ErrStore
	}
	_, err = f.Readdirnames(1)
	if e := f.Close(); e != nil || err != io.EOF {
		return empty, ErrConflict
	}
	s := Site{
		Role: role, Engine: engine, Schema: schema,
		KeyPlan: plan, Configuration: configuration, Source: source, Authority: authority,
	}
	for _, id := range []*uuid.UUID{&s.Authority, &s.Domain, &s.Attempt} {
		if *id != uuid.Nil {
			continue
		}
		*id, err = uuid.NewRandom()
		if err != nil {
			return empty, ErrStore
		}
	}
	if !s.valid() {
		return empty, ErrStore
	}
	if err = publish(dir, intentFile, s); err != nil {
		return empty, err
	}
	return s, nil
}

// ReadIntent never authorizes resume. Compare it with the operator's
// original attempt and manifest before passing it to Resume.
func ReadIntent(dir string) (Site, error) {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || !privateDir(dir) {
		return Site{}, ErrStore
	}
	s, err := metadata[Site](dir, intentFile)
	if err != nil || !s.valid() {
		return Site{}, ErrStore
	}
	return s, nil
}

func acquire(dir string, s Site) (*os.File, error) {
	actual, err := ReadIntent(dir)
	if err != nil || actual != s {
		return nil, ErrStore
	}
	f, err := regular(filepath.Join(dir, intentFile))
	if err != nil {
		return nil, ErrStore
	}
	if lockOwner(f) != nil {
		f.Close()
		return nil, ErrBusy
	}
	return f, nil
}

// PossessionCheck is the trusted local signer's verification boundary. It
// must verify the approved key plan, both signers for a composite, and a
// fresh signature on the given challenge against the supplied SPKI. It
// must never create a key. A nil verifier or any error refuses enrollment.
type PossessionCheck func(site Site, spki, challenge []byte) error

func derLimits() composite.DERLimits {
	return composite.DERLimits{MaxBytes: composite.MaxTransportChainDERBytes, MaxDepth: 32, MaxElements: 10000}
}

func requestKey(der []byte) ([]byte, error) {
	if len(der) == 0 || len(der) > maxDER {
		return nil, ErrInvalid
	}
	if r, err := x509.ParseCertificateRequest(der); err == nil && r.CheckSignature() == nil {
		return r.RawSubjectPublicKeyInfo, nil
	}
	if r, err := composite.ParseCertificateRequest(der, derLimits()); err == nil && r.VerifySignature(r.SubjectPublicKey()) == nil {
		if m, err := r.Metadata(); err == nil {
			return m.RawSubjectPublicKeyInfo, nil
		}
	}
	if r, err := composite.ParseSLHCertificateRequest(der, derLimits()); err == nil {
		if m, err := r.Metadata(); err == nil {
			return m.RawSubjectPublicKeyInfo, nil
		}
	}
	return nil, ErrInvalid
}

func validateEnrollment(s Site, csr []byte) (Config, []byte, error) {
	spki, err := requestKey(csr)
	if err != nil {
		return Config{}, nil, err
	}
	if _, err := identity.ParseSPKI(spki); err != nil {
		return Config{}, nil, ErrInvalid
	}
	return Config{Site: s, CSR: sha256.Sum256(csr), PublicKey: sha256.Sum256(spki), Epoch: 1, Revision: 1}, spki, nil
}

func matches(dir, name string, c Config) error {
	actual, err := metadata[Config](dir, name)
	if err != nil {
		return err
	}
	if actual != c {
		return ErrConflict
	}
	return nil
}

func checkMarker(tx transaction, c Config) error {
	m, err := read[Config](tx, encode([]byte("site")))
	if err != nil || !c.valid() || m != c {
		return ErrStore
	}
	return nil
}

func probe(path string, c Config) error {
	return inspectMarker(path, c, nil)
}

func inspect(path string, c Config, importing bool) error {
	return inspectMarker(path, c, &importing)
}

func inspectMarker(path string, c Config, mode *bool) error {
	if !privateDir(path) {
		return ErrStore
	}
	db, err := openDB(path, c.Site.Engine, false, true)
	if err != nil {
		return err
	}
	err = db.view(func(tx transaction) error {
		if mode == nil {
			return checkMarker(tx, c)
		}
		return checkLiveFiles(tx, filepath.Dir(path), c, *mode)
	})
	if closeErr := db.close(); closeErr != nil || err != nil {
		return ErrStore
	}
	return nil
}

// Init owns a dedicated directory. An unknown file can be evidence of
// a previous deployment. Do not interpret it as a fresh site.
func pendingLayout(dir string) bool {
	f, err := os.Open(dir)
	if err != nil {
		return false
	}
	defer f.Close()
	// Bound inspection after interrupted publications. Beyond sixteen
	// residual files, require explicit offline cleanup by the operator.
	const maxEntries = 4 + 16
	residual := 0
	names, err := f.Readdirnames(maxEntries + 1)
	if err != nil || len(names) > maxEntries {
		return false
	}
	for _, name := range names {
		switch name {
		case intentFile, bindingFile, sealedFile, dataDir:
		default:
			residual++
			if residual > 16 {
				return false
			}
			digits, ok := strings.CutPrefix(name, ".registry-")
			if !ok || len(digits) == 0 || len(digits) > 10 || strings.Trim(digits, "0123456789") != "" {
				return false
			}
			info, err := os.Lstat(filepath.Join(dir, name))
			if err != nil || !info.Mode().IsRegular() || info.Size() > maxRecord {
				return false
			}
		}
	}
	return true
}

// Resume completes an explicit initialization using the same site, local
// key references and exact public signed CSR. The initial request is archived
// with the database marker. A completed site is only inspected. An
// incomplete or uncertain engine creation needs offline reconciliation.
func Resume(dir string, s Site, csr []byte, verify PossessionCheck) (Config, error) {
	var empty Config
	if verify == nil || !s.valid() || (s.Engine != Bolt && s.Engine != BadgerV1 && s.Engine != BadgerV2) {
		return empty, ErrInvalid
	}
	owner, err := acquire(dir, s)
	if err != nil {
		return empty, err
	}
	defer owner.Close()
	c, spki, err := validateEnrollment(s, csr)
	if err != nil {
		return empty, err
	}
	path := filepath.Join(dir, dataDir)
	if err = matches(dir, configFile, c); err == nil {
		if matches(dir, bindingFile, c) != nil || matches(dir, sealedFile, c) != nil || probe(path, c) != nil {
			return empty, ErrStore
		}
		return c, nil
	} else if err != ErrMissing {
		return empty, err
	}
	if !pendingLayout(dir) {
		return empty, ErrStore
	}
	bindingErr := matches(dir, bindingFile, c)
	if bindingErr != nil && bindingErr != ErrMissing {
		return empty, bindingErr
	}
	sealErr := matches(dir, sealedFile, c)
	if sealErr != nil && sealErr != ErrMissing {
		return empty, sealErr
	}
	_, statErr := os.Lstat(path)
	absent := errors.Is(statErr, os.ErrNotExist)
	if (statErr != nil && !absent) || (sealErr == nil && absent) || (bindingErr == ErrMissing && (!absent || sealErr == nil)) {
		return empty, ErrStore
	}
	var nonce [32]byte
	if _, err = rand.Read(nonce[:]); err != nil || verify(s, bytes.Clone(spki), nonce[:]) != nil {
		return empty, ErrInvalid
	}
	if bindingErr == ErrMissing {
		if err = publish(dir, bindingFile, c); err != nil {
			return empty, err
		}
	}
	if absent {
		stage := filepath.Join(dir, ".prepare-"+s.Attempt.String())
		if err := makeSite(stage); err != nil || !privateDir(stage) {
			return empty, ErrStore
		}
		db, err := openDB(stage, s.Engine, true, false)
		if err != nil {
			return empty, err
		}
		err = db.update(func(tx transaction) error {
			if err := immutableBytes(tx, c.index("initial-csr", s.Attempt[:]), csr); err != nil {
				return err
			}
			return insert(tx, encode([]byte("site")), c)
		})
		closeErr := db.close()
		if err != nil {
			return empty, uncertainSite("initial transaction", err)
		}
		if closeErr != nil {
			return empty, uncertainSite("initial database close", closeErr)
		}
		if syncErr := syncDirectory(stage); syncErr != nil {
			return empty, uncertainSite("staging sync", syncErr)
		}
		if err = installSite(stage, path); err != nil {
			return empty, err
		}
		if syncErr := syncDirectory(dir); syncErr != nil {
			return empty, uncertainSite("site sync", syncErr)
		}
	}
	if err = probe(path, c); err != nil {
		return empty, err
	}
	if sealErr == ErrMissing {
		if err = publish(dir, sealedFile, c); err != nil {
			return empty, err
		}
	}
	if err = publish(dir, configFile, c); err != nil {
		return empty, err
	}
	return c, nil
}

func installSite(stage, path string) error {
	if err := moveSite(stage, path); err != nil {
		return uncertainSite("staging rename", err)
	}
	return nil
}

// Published reads the public local configuration without opening a driver.
// Check it against the operator's authority and configuration before Open.
// A local file does not prove freshness after restoration of a whole site.
func Published(dir string) (Config, error) {
	site, err := ReadIntent(dir)
	if err != nil {
		return Config{}, err
	}
	c, err := metadata[Config](dir, configFile)
	if err != nil || !c.valid() || c.Site != site {
		return Config{}, ErrStore
	}
	return c, nil
}

// Open checks the exact externally expected configuration and all durable
// markers before opening any write handle. It never initializes a site.
func Open(dir string, c Config) (*Store, error) {
	return openSite(dir, c, false)
}

func openSite(dir string, c Config, importing bool) (*Store, error) {
	if !c.valid() {
		return nil, ErrInvalid
	}
	owner, err := acquire(dir, c.Site)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			owner.Close()
		}
	}()
	path := filepath.Join(dir, dataDir)
	for _, file := range []string{bindingFile, sealedFile, configFile} {
		if matches(dir, file, c) != nil {
			return nil, ErrStore
		}
	}
	if err = checkRestoreFiles(dir, c); err != nil {
		return nil, err
	}
	if err = inspect(path, c, importing); err != nil {
		return nil, err
	}
	db, err := openDB(path, c.Site.Engine, false, false)
	if err != nil {
		return nil, err
	}
	if err = db.view(func(tx transaction) error { return checkLiveFiles(tx, dir, c, importing) }); err != nil {
		db.close()
		return nil, ErrStore
	}
	ok = true
	return &Store{owner: owner, db: db, config: c, importing: importing, now: time.Now}, nil
}
