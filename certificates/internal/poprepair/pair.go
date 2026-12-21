// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package poprepair

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/maintenancecli"
	"github.com/smallstep/nosql"
)

// Pair contains the two verified backup locations. When both logical stores
// use one physical database, both fields identify the same backup.
type Pair struct {
	ACME      *Backup
	Authority *Backup
}

// CopyOpenedPair requires the caller to keep both original handles open and
// idle for the entire operation. Opening each copied database verifies that
// its files can be read by the selected real backend. This is an offline
// prerequisite, not a restore or repair operation.
func CopyOpenedPair(acmeStore, authorityStore nosql.DB,
	driver, acmeSource, authoritySource, destination string,
) (*Pair, error) {
	if acmeStore == nil || authorityStore == nil ||
		(driver != "bbolt" && driver != "badgerv1" &&
			driver != "badgerv2") ||
		acmeSource == "" || authoritySource == "" || destination == "" {
		return nil, errors.New("invalid offline database backup request")
	}
	acmePath, err := filepath.Abs(acmeSource)
	if err != nil {
		return nil, err
	}
	authorityPath, err := filepath.Abs(authoritySource)
	if err != nil {
		return nil, err
	}
	shared := strings.EqualFold(acmePath, authorityPath)
	if shared != (acmeStore == authorityStore) {
		return nil, errors.New("database handle and path sharing disagree")
	}
	destination, err = filepath.Abs(destination)
	if err != nil {
		return nil, err
	}
	if strings.EqualFold(destination, acmePath) ||
		within(acmePath, destination) || within(destination, acmePath) ||
		strings.EqualFold(destination, authorityPath) ||
		within(authorityPath, destination) ||
		within(destination, authorityPath) {
		return nil, errors.New("backup directory overlaps a database")
	}
	parent, err := maintenancecli.PrivateOutputParent(destination)
	if err != nil {
		return nil, errors.New("backup parent is not private")
	}
	if _, err := os.Lstat(destination); err == nil {
		return nil, errors.New("backup directory already exists")
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	if err := os.Mkdir(destination, 0700); err != nil {
		return nil, err
	}
	created, err := maintenancecli.PrivateDirectory(destination)
	if err != nil ||
		!maintenancecli.SamePrivateOutputParent(destination, parent) {
		return nil, errors.New("backup directory is not private or stable")
	}
	acmeBackup, err := CopyStableDatabase(acmePath,
		filepath.Join(destination, "acme.db"))
	if err != nil {
		return nil, err
	}
	var authorityBackup *Backup
	if shared {
		authorityBackup = acmeBackup
	} else {
		authorityBackup, err = CopyStableDatabase(authorityPath,
			filepath.Join(destination, "authority.db"))
		if err != nil {
			return nil, err
		}
	}
	var options []nosql.Option
	if driver != "bbolt" {
		options = append(options,
			nosql.WithBadgerFileLoadingMode(nosql.BadgerFileIO))
	}
	backups := []*Backup{acmeBackup}
	if !shared {
		backups = append(backups, authorityBackup)
	}
	for _, backup := range backups {
		copy, err := nosql.New(driver, backup.Destination, options...)
		if err != nil {
			return nil, err
		}
		if err := copy.Close(); err != nil {
			return nil, err
		}
	}
	acmeAfter, err := inventory(acmePath)
	if err != nil {
		return nil, err
	}
	if !slices.Equal(acmeBackup.SourceFiles, acmeAfter) {
		return nil, errors.New("database changed during backup verification")
	}
	if !shared {
		authorityAfter, err := inventory(authorityPath)
		if err != nil {
			return nil, err
		}
		if !slices.Equal(authorityBackup.SourceFiles, authorityAfter) {
			return nil, errors.New("database changed during backup verification")
		}
	}
	for _, backup := range backups {
		final, err := inventory(backup.Destination)
		if err != nil {
			return nil, err
		}
		backup.Files = final
	}
	final, err := maintenancecli.PrivateDirectory(destination)
	if err != nil || !os.SameFile(created, final) ||
		!maintenancecli.SamePrivateOutputParent(destination, parent) {
		return nil, errors.New("backup directory changed during verification")
	}
	return &Pair{ACME: acmeBackup, Authority: authorityBackup}, nil
}
