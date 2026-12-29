// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

// OpenGenerationFilesForBootstrap is an explicit administrative operation for
// a new instance, or for completion of an already anchored generation. It may
// exclusively create two absent files, or the missing configuration file when
// the existing anchor has a valid complete generation for the pinned instance.
// It never recreates a missing anchor beside an existing configuration.
// No table or trust record is created until ApplyGeneration. Close removes only
// files created by this call if no generation reached either domain. After an
// anchored or uncertain result it preserves them for explicit inspection.
// Parents must already exist and remain under operator control with writers
// stopped. This is not an initializer or migration for an historical instance.
func OpenGenerationFilesForBootstrap(ctx context.Context, configurationPath, anchorPath string,
	pin TrustInstancePin, maxPolicyBytes int, lockTimeout time.Duration,
) (*GenerationFiles, error) {
	if ctx == nil || lockTimeout <= 0 || maxPolicyBytes <= 0 || maxPolicyBytes > database.MaxBoundedGetValueBytes-40 ||
		configurationPath == "" || anchorPath == "" {
		return nil, ErrState
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	identity, err := pin.Identity()
	if err != nil {
		return nil, err
	}
	configAbs, err := filepath.Abs(configurationPath)
	if err != nil {
		return nil, err
	}
	anchorAbs, err := filepath.Abs(anchorPath)
	if err != nil {
		return nil, err
	}
	if configAbs == anchorAbs {
		return nil, ErrState
	}
	_, configErr := os.Lstat(configAbs)
	_, anchorErr := os.Lstat(anchorAbs)
	configMissing := errors.Is(configErr, os.ErrNotExist)
	anchorMissing := errors.Is(anchorErr, os.ErrNotExist)
	if configErr != nil && !configMissing || anchorErr != nil && !anchorMissing {
		return nil, errors.Join(configErr, anchorErr)
	}
	if !configMissing && !anchorMissing {
		return OpenGenerationFilesForUpdate(ctx, configAbs, anchorAbs, pin, maxPolicyBytes, lockTimeout)
	}
	if !configMissing {
		return nil, ErrState
	}
	files := new(GenerationFiles)
	if !anchorMissing {
		anchor, err := inspectGenerationFile(anchorAbs)
		if err != nil {
			return nil, err
		}
		// Reject a foreign or historical anchor before creating any file or
		// opening it for write. The subsequent file handle is identity-bound.
		reader, err := anchor.open(true, lockTimeout)
		if err != nil {
			return nil, err
		}
		checkErr := inspectGenerationBootstrapAnchor(ctx, reader, identity, maxPolicyBytes)
		if err := errors.Join(checkErr, reader.Close()); err != nil {
			return nil, err
		}
		files.anchor, err = anchor.open(false, lockTimeout)
		if err != nil {
			return nil, err
		}
		if err := inspectGenerationBootstrapAnchor(ctx, files.anchor, identity, maxPolicyBytes); err != nil {
			return nil, errors.Join(err, files.Close())
		}
	}
	files.configuration, err = createGenerationFile(configAbs, lockTimeout, &files.created)
	if err != nil {
		return nil, errors.Join(err, files.Close())
	}
	if anchorMissing {
		files.anchor, err = createGenerationFile(anchorAbs, lockTimeout, &files.created)
		if err != nil {
			return nil, errors.Join(err, files.Close())
		}
	}
	files.GenerationStore, err = OpenGenerationForUpdate(ctx, files.configuration, files.anchor, pin, maxPolicyBytes)
	if err != nil {
		return nil, errors.Join(err, files.Close())
	}
	return files, nil
}

func inspectGenerationBootstrapAnchor(ctx context.Context, owner database.DB, identity [32]byte, maxPolicy int) error {
	db, ok := owner.(generationDatabase)
	if !ok {
		return ErrState
	}
	domain := generationDomain{db: db, identity: identity, role: generationAnchor, maxPolicy: maxPolicy,
		limits: generationRecordLimits{MaxHeads: 1}, readSecurityBytes: database.MaxBoundedGetValueBytes}
	raw, _, err := domain.capture(ctx)
	if err != nil {
		return err
	}
	_, _, err = domain.decodeComplete(raw)
	return err
}

func createGenerationFile(path string, lockTimeout time.Duration, created *[]generationFileIdentity) (database.DB, error) {
	owner, err := nosql.New(nosql.BBoltDriver, path, nosql.WithFileOptions(database.FileOptions{
		LockTimeout: lockTimeout,
		OpenFile: func(name string, flags int, mode os.FileMode) (*os.File, error) {
			if name != path || flags&os.O_TRUNC != 0 {
				return nil, ErrState
			}
			file, err := os.OpenFile(name, flags|os.O_CREATE|os.O_EXCL, 0600)
			if err != nil {
				return nil, err
			}
			info, err := file.Stat()
			if err != nil {
				return nil, errors.Join(err, file.Close())
			}
			*created = append(*created, generationFileIdentity{path: path, info: info})
			return file, nil
		},
	}))
	if err != nil {
		// A failed nosql Open does not yield a usable handle to Close.
		return nil, err
	}
	return owner, nil
}

func removeUnusedGenerationFile(created generationFileIdentity) error {
	current, err := os.Lstat(created.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !current.Mode().IsRegular() || !os.SameFile(current, created.info) {
		return ErrState
	}
	return os.Remove(created.path)
}
