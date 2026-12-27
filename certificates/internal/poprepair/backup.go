// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package poprepair contains the local backup checks used before an operator
// changes an interrupted ACME PoP order. It does not expose a network service.
package poprepair

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/maintenancecli"
	"github.com/smallstep/nosql"
)

// FileDigest names one file relative to a database root. The hash is over
// its exact bytes; no private data is included in diagnostics.
type FileDigest = nosql.LocalFileDigest

// Backup holds the verified source and copied file inventories. The database
// handles must remain open and exclusively owned by the caller throughout.
type Backup struct {
	Source      string
	Destination string
	SourceFiles []FileDigest
	Files       []FileDigest
}

// CopyStableDatabase copies an opened, idle local database to a new path.
// A changed source inventory or byte hash aborts before repair. The caller
// must independently reopen and validate the copy before permitting mutation.
func CopyStableDatabase(source, destination string) (*Backup, error) {
	if source == "" || destination == "" {
		return nil, errors.New("database backup paths are required")
	}
	source, err := filepath.Abs(source)
	if err != nil {
		return nil, err
	}
	destination, err = filepath.Abs(destination)
	if err != nil {
		return nil, err
	}
	if strings.EqualFold(source, destination) || within(source, destination) ||
		within(destination, source) {
		return nil, errors.New("database backup paths overlap")
	}
	sourceParent, err := maintenancecli.PrivateOutputParent(source)
	if err != nil {
		return nil, errors.New("database source parent is not private")
	}
	parent, err := maintenancecli.PrivateOutputParent(destination)
	if err != nil {
		return nil, errors.New("database backup parent is not private")
	}
	if _, err := os.Lstat(destination); err == nil {
		return nil, errors.New("database backup destination already exists")
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	files, err := nosql.CopyIdleLocalFiles(source, destination, nosql.LocalCopyProtection{
		Directory: func(path string) error {
			_, err := maintenancecli.PrivateDirectory(path)
			return err
		},
		File: maintenancecli.PrivateOpenFile,
		Paths: func() error {
			if !maintenancecli.SamePrivateOutputParent(source, sourceParent) ||
				!maintenancecli.SamePrivateOutputParent(destination, parent) {
				return errors.New("database path changed during backup verification")
			}
			return nil
		},
	})
	if err != nil {
		return nil, err
	}
	return &Backup{
		Source: source, Destination: destination,
		SourceFiles: files, Files: append([]FileDigest(nil), files...),
	}, nil
}

func within(parent, child string) bool {
	relative, err := filepath.Rel(parent, child)
	return err == nil && relative != "." && relative != ".." &&
		!strings.HasPrefix(relative, ".."+string(os.PathSeparator))
}

// inventory delegates all physical layout and byte inspection to nosql.
func inventory(root string) ([]FileDigest, error) {
	return nosql.InspectIdleLocalFiles(root)
}
