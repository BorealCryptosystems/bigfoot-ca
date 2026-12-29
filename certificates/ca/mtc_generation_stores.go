// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sync"

	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

type mtcGenerationOwners struct {
	configuration *authoritydb.DB
	anchor        *authoritydb.DB
	once          sync.Once
	err           error
}

func (owners *mtcGenerationOwners) Close() error {
	owners.once.Do(func() {
		owners.err = errors.Join(owners.anchor.Shutdown(), owners.configuration.Shutdown())
	})
	return owners.err
}

// Existing handles are admitted before policy use. Native driver recovery is
// allowed, but no table, marker, policy or checkpoint is initialized here.
// Inspection uses read-only local handles and performs no application writes.
func openMTCGenerationStores(ctx context.Context, options mtcLifecycleOptions,
	pin truststate.TrustInstancePin, inspect bool, excludedTargets ...[]byte,
) (*truststate.GenerationStore, io.Closer, error) {
	if options.stateStore == nil {
		var files *truststate.GenerationFiles
		var err error
		if inspect {
			files, err = truststate.OpenGenerationFilesForInspection(ctx, options.statePath, options.anchorPath,
				pin, options.client.MaxPolicyBytes, options.lockTimeout)
		} else {
			files, err = truststate.OpenGenerationFilesForUse(ctx, options.statePath, options.anchorPath,
				pin, options.client.MaxPolicyBytes, options.lockTimeout)
		}
		if err != nil {
			return nil, nil, err
		}
		return files.GenerationStore, files, nil
	}
	if options.anchorStore == nil || options.statePath != "" || options.anchorPath != "" {
		return nil, nil, errMTCServices
	}
	fileOptions := database.FileOptions{ReadOnly: inspect, ExistingOnly: true, LockTimeout: options.lockTimeout}
	state, err := authoritydb.OpenExistingForRole(options.stateStore, fileOptions)
	if err != nil {
		return nil, nil, errors.New("MTC generation configuration store cannot be opened")
	}
	anchor, err := authoritydb.OpenExistingForRole(options.anchorStore, fileOptions)
	if err != nil {
		return nil, nil, errors.Join(errors.New("MTC generation anchor store cannot be opened"), state.Shutdown())
	}
	owners := &mtcGenerationOwners{configuration: state, anchor: anchor}
	fail := func(cause error) (*truststate.GenerationStore, io.Closer, error) {
		if closeErr := owners.Close(); closeErr != nil {
			return nil, nil, errors.Join(cause, closeErr)
		}
		return nil, nil, cause
	}
	scope, err := nosql.HandleTransactionScope(state)
	if err != nil {
		return fail(err)
	}
	if scope == database.SharedTransactions {
		if err := checkMTCGenerationSharedDomains(ctx, owners, options, excludedTargets); err != nil {
			return fail(err)
		}
	} else if len(excludedTargets) != 0 {
		return fail(errMTCServices)
	} else {
		for _, owner := range []*authoritydb.DB{state, anchor} {
			inspector, ok := owner.DB.(interface{ HasOnlyTable([]byte) (bool, error) })
			if !ok {
				return fail(errMTCServices)
			}
			only, err := inspector.HasOnlyTable([]byte(truststate.GenerationTableName))
			if err != nil || !only {
				return fail(errors.New("MTC generation domain is not an existing dedicated store"))
			}
		}
	}
	var store *truststate.GenerationStore
	if inspect {
		store, err = truststate.OpenGenerationForInspection(ctx, state, anchor, pin, options.client.MaxPolicyBytes)
	} else {
		store, err = truststate.OpenGenerationForUse(ctx, state, anchor, pin, options.client.MaxPolicyBytes)
	}
	if err != nil {
		return fail(err)
	}
	return store, owners, nil
}

func checkMTCGenerationSharedDomains(ctx context.Context, owners *mtcGenerationOwners,
	options mtcLifecycleOptions, excluded [][]byte,
) error {
	var targets [2][]byte
	for index, store := range []*authoritydb.DB{owners.configuration, owners.anchor} {
		if !store.SQLSchemaValidationOnly() {
			return errMTCServices
		}
		target, err := store.SQLMigrationTargetIdentity(ctx)
		if err != nil || len(target) == 0 || len(target) > 4096 {
			return errors.New("MTC generation store target is unavailable")
		}
		for _, other := range excluded {
			if len(other) == 0 || len(other) > 4096 || bytes.Equal(target, other) {
				return errors.New("MTC generation target overlaps another CA store")
			}
		}
		targets[index] = target
		present, err := nosql.TableExists(store, authorityRoleTable)
		if err != nil || present {
			return errors.New("MTC generation store contains an authority or is unavailable")
		}
		present, err = nosql.TableExists(store, emptySQLInitTable)
		if err != nil || !present {
			return errors.New("MTC generation initialization marker table is unavailable")
		}
		if _, err := store.GetBounded(emptySQLInitTable, emptySQLInitKey, 32); !database.IsErrNotFound(err) {
			return errors.New("MTC generation schema initialization is incomplete")
		}
		expected := options.stateDomainID
		if index == 1 {
			expected = options.anchorDomainID
		}
		id, err := readMTCSQLDomainID(store)
		if err != nil || expected == ([32]byte{}) || id != expected {
			return errors.New("MTC generation store differs from the configured restoration domain")
		}
	}
	if bytes.Equal(targets[0], targets[1]) || options.stateDomainID == options.anchorDomainID {
		return errors.New("MTC generation restoration domains are not independent")
	}
	return nil
}
