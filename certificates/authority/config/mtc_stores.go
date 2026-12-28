// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/smallstep/nosql"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
)

type localMTCTarget struct {
	path      string
	directory bool
}

func localMTCDriver(name string) string {
	driver, err := nosql.CanonicalLocalDriver(name)
	if err != nil {
		return ""
	}
	return driver
}

func canonicalLocalMTCTarget(path string) (string, error) {
	if path == "" {
		return "", errors.New("MTC store target is absent")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err == nil {
		return resolved, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(abs))
	if err != nil {
		return "", err
	}
	return filepath.Join(parent, filepath.Base(abs)), nil
}

func localMTCTargets(store *db.Config) ([]localMTCTarget, error) {
	if store == nil {
		return nil, errors.New("MTC local store driver or target is absent")
	}
	locations, err := nosql.LocalStorePaths(store.Type, store.DataSource, store.ValueDir)
	if err != nil {
		return nil, fmt.Errorf("MTC local store: %w", err)
	}
	targets := make([]localMTCTarget, 0, len(locations))
	for _, location := range locations {
		path, err := canonicalLocalMTCTarget(location.Path)
		if err != nil {
			return nil, err
		}
		targets = append(targets, localMTCTarget{path: path, directory: location.Directory})
	}
	return targets, nil
}

// CanonicalMTCLocalStorePaths returns the physical targets that the durable
// authority role binds to a local store. An empty second path means that
// values reside in the primary target.
func CanonicalMTCLocalStorePaths(store *db.Config) (string, string, error) {
	targets, err := localMTCTargets(store)
	if err != nil {
		return "", "", err
	}
	if len(targets) == 1 || targets[0].path == targets[1].path {
		return targets[0].path, "", nil
	}
	return targets[0].path, targets[1].path, nil
}

func sameLocalMTCTarget(a, b localMTCTarget) (bool, error) {
	if runtime.GOOS == "windows" {
		if strings.EqualFold(a.path, b.path) {
			return true, nil
		}
	} else if a.path == b.path {
		return true, nil
	}
	aInfo, aErr := os.Stat(a.path)
	bInfo, bErr := os.Stat(b.path)
	if aErr != nil && !errors.Is(aErr, os.ErrNotExist) {
		return false, aErr
	}
	if bErr != nil && !errors.Is(bErr, os.ErrNotExist) {
		return false, bErr
	}
	if aErr == nil && bErr == nil && os.SameFile(aInfo, bInfo) {
		return true, nil
	}
	if !a.directory && !b.directory {
		return false, nil
	}
	for _, pair := range [][2]string{{a.path, b.path}, {b.path, a.path}} {
		rel, err := filepath.Rel(pair[0], pair[1])
		if err == nil && rel != "." && rel != ".." &&
			!strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return true, nil
		}
	}
	return false, nil
}

func (m *MTCConfig) validateLocalStoreTopology(authority *db.Config) error {
	if m == nil || authority == nil ||
		m.JournalPath != "" || m.ViewPath != "" ||
		m.ViewStore == nil {
		return errors.New("mtc: local journal uses the authority store and requires a separate viewStore")
	}
	driver := localMTCDriver(authority.Type)
	if driver == "" || localMTCDriver(m.ViewStore.Type) != driver {
		return errors.New("mtc: local authority and view must use the same driver")
	}
	stores := []*db.Config{authority, m.ViewStore}
	if lifecycle := m.Lifecycle; lifecycle != nil {
		if lifecycle.StatePath != "" || lifecycle.AnchorPath != "" ||
			lifecycle.StateStore == nil || lifecycle.AnchorStore == nil ||
			localMTCDriver(lifecycle.StateStore.Type) != driver ||
			localMTCDriver(lifecycle.AnchorStore.Type) != driver {
			return errors.New("mtc: local lifecycle stores must use the authority driver")
		}
		stores = append(stores, lifecycle.StateStore, lifecycle.AnchorStore)
	}
	var prior []localMTCTarget
	for index, store := range stores {
		targets, err := localMTCTargets(store)
		if err != nil {
			return fmt.Errorf("mtc: local store %d: %w", index, err)
		}
		for _, target := range targets {
			for _, earlier := range prior {
				overlap, err := sameLocalMTCTarget(target, earlier)
				if err != nil {
					return fmt.Errorf("mtc: inspect local restoration targets: %w", err)
				}
				if overlap {
					return errors.New("mtc: local restoration targets overlap")
				}
			}
		}
		prior = append(prior, targets...)
	}
	return nil
}
