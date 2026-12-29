// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

// GenerationFiles owns the two local bbolt handles opened through nosql.
// Callers must stop every user of GenerationStore before Close. File paths
// must be in an operator-controlled tree; the two files require independent
// restoration domains. Other drivers use the borrowed-handle constructors.
type GenerationFiles struct {
	*GenerationStore
	configuration database.DB
	anchor        database.DB
	closeOnce     sync.Once
	closeErr      error
	created       []generationFileIdentity
}

func (files *GenerationFiles) Close() error {
	if files == nil {
		return nil
	}
	files.closeOnce.Do(func() {
		discard := len(files.created) != 0
		if discard && files.GenerationStore != nil {
			captured, err := files.pair.capture(context.Background())
			_, empty := captured.status.(generationEmpty)
			discard = err == nil && empty
			files.closeErr = errors.Join(files.closeErr, err)
		}
		if files.anchor != nil {
			files.closeErr = errors.Join(files.closeErr, files.anchor.Close())
		}
		if files.configuration != nil {
			files.closeErr = errors.Join(files.closeErr, files.configuration.Close())
		}
		if discard && files.closeErr == nil {
			for _, created := range files.created {
				files.closeErr = errors.Join(files.closeErr, removeUnusedGenerationFile(created))
			}
		}
	})
	return files.closeErr
}

// OpenGenerationFilesForInspection opens only existing regular files, with
// ReadOnly and ExistingOnly enforced by nosql. Missing, uninitialized,
// historical, foreign or interrupted domains fail without repair or creation.
// lockTimeout bounds native file-lock acquisition, not validation runtime.
func OpenGenerationFilesForInspection(ctx context.Context, configurationPath, anchorPath string,
	pin TrustInstancePin, maxPolicyBytes int, lockTimeout time.Duration,
) (*GenerationFiles, error) {
	return openGenerationFiles(ctx, configurationPath, anchorPath, pin, maxPolicyBytes, lockTimeout, true)
}

// OpenGenerationFilesForUpdate opens existing files for an explicit operator
// action. Opening performs no schema initialization or generation application.
// A partially installed generation can be inspected and explicitly completed;
// it is never admitted as current trust merely by opening these handles.
func OpenGenerationFilesForUpdate(ctx context.Context, configurationPath, anchorPath string,
	pin TrustInstancePin, maxPolicyBytes int, lockTimeout time.Duration,
) (*GenerationFiles, error) {
	return openGenerationFiles(ctx, configurationPath, anchorPath, pin, maxPolicyBytes, lockTimeout, false)
}

type generationFileIdentity struct {
	path string
	info os.FileInfo
}

func inspectGenerationFile(path string) (generationFileIdentity, error) {
	if path == "" {
		return generationFileIdentity{}, ErrState
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return generationFileIdentity{}, err
	}
	info, err := os.Lstat(abs)
	if err != nil {
		return generationFileIdentity{}, err
	}
	if !info.Mode().IsRegular() || info.Size() == 0 {
		return generationFileIdentity{}, ErrState
	}
	return generationFileIdentity{path: abs, info: info}, nil
}

func (identity generationFileIdentity) open(readOnly bool, lockTimeout time.Duration) (database.DB, error) {
	return nosql.New(nosql.BBoltDriver, identity.path, nosql.WithFileOptions(database.FileOptions{
		ReadOnly: readOnly, ExistingOnly: true, LockTimeout: lockTimeout,
		OpenFile: func(name string, flags int, mode os.FileMode) (*os.File, error) {
			if name != identity.path || flags&(os.O_CREATE|os.O_TRUNC) != 0 ||
				readOnly && flags&(os.O_WRONLY|os.O_RDWR) != 0 {
				return nil, ErrState
			}
			file, err := os.OpenFile(name, flags, mode)
			if err != nil {
				return nil, err
			}
			actual, statErr := file.Stat()
			current, pathErr := os.Lstat(name)
			if statErr != nil || pathErr != nil || !actual.Mode().IsRegular() || !current.Mode().IsRegular() ||
				!os.SameFile(identity.info, actual) || !os.SameFile(current, actual) {
				return nil, errors.Join(ErrState, statErr, pathErr, file.Close())
			}
			return file, nil
		},
	}))
}

func openGenerationFiles(ctx context.Context, configurationPath, anchorPath string, pin TrustInstancePin,
	maxPolicyBytes int, lockTimeout time.Duration, readOnly bool,
) (*GenerationFiles, error) {
	if ctx == nil || lockTimeout <= 0 || maxPolicyBytes <= 0 || maxPolicyBytes > database.MaxBoundedGetValueBytes-40 {
		return nil, ErrState
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if _, err := pin.Identity(); err != nil {
		return nil, err
	}
	configuration, err := inspectGenerationFile(configurationPath)
	if err != nil {
		return nil, err
	}
	anchor, err := inspectGenerationFile(anchorPath)
	if err != nil {
		return nil, err
	}
	if configuration.path == anchor.path || os.SameFile(configuration.info, anchor.info) {
		return nil, ErrState
	}
	configDB, err := configuration.open(readOnly, lockTimeout)
	if err != nil {
		return nil, err
	}
	anchorDB, err := anchor.open(readOnly, lockTimeout)
	if err != nil {
		return nil, errors.Join(err, configDB.Close())
	}
	files := &GenerationFiles{configuration: configDB, anchor: anchorDB}
	if readOnly {
		files.GenerationStore, err = OpenGenerationForInspection(ctx, configDB, anchorDB, pin, maxPolicyBytes)
	} else {
		files.GenerationStore, err = OpenGenerationForUpdate(ctx, configDB, anchorDB, pin, maxPolicyBytes)
	}
	if err != nil {
		return nil, errors.Join(err, files.Close())
	}
	return files, nil
}
