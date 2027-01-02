//go:build windows || darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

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
	if _, err := nosql.DriverScope(string(engine)); err != nil {
		return empty, err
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
	if _, err := nosql.DriverScope(string(s.Engine)); err != nil {
		return nil, err
	}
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
	if errors.Is(err, database.ErrJournalReplayRequired) {
		return inspectJournalCopy(path, c, mode)
	}
	if err != nil {
		return err
	}
	return inspectAndClose(db, filepath.Dir(path), c, mode)
}

func inspectAndClose(db backend, dir string, c Config, mode *bool) error {
	err := db.view(func(tx transaction) error {
		if mode == nil {
			return checkMarker(tx, c)
		}
		return checkLiveFiles(tx, dir, c, *mode)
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
	s := &Store{owner: owner, db: db, config: c, importing: importing, now: time.Now}
	if err = s.cleanObjectStages(context.Background(), true); err != nil {
		db.close()
		return nil, err
	}
	ok = true
	return s, nil
}
