//go:build !(windows || darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris)

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/smallstep/nosql/database"
)

var errSiteUnavailable = errors.Join(ErrStore, errors.ErrUnsupported)

func Begin(string, Engine, Digest, Digest) (Site, error) { return Site{}, errSiteUnavailable }
func ReadIntent(string) (Site, error)                    { return Site{}, errSiteUnavailable }
func Resume(string, Site, []byte, PossessionCheck) (Config, error) {
	return Config{}, errSiteUnavailable
}
func Published(string) (Config, error)    { return Config{}, errSiteUnavailable }
func Open(string, Config) (*Store, error) { return nil, errSiteUnavailable }
func ResumeDatabase(context.Context, string, database.TransactionalDB, Site, []byte, PossessionCheck) (Config, error) {
	return Config{}, errSiteUnavailable
}
func FreezeBackup(context.Context, string, string, Config, RecoveryLimits) (FrozenInventory, error) {
	return FrozenInventory{}, errSiteUnavailable
}
func RestoreBackup(context.Context, string, string, FrozenInventory, Digest, RecoveryLimits) (Config, error) {
	return Config{}, errSiteUnavailable
}
func InspectInventory(context.Context, string, Config, InventoryLimits) (PublicInventory, error) {
	return PublicInventory{}, errSiteUnavailable
}

func beginSite(string, Engine, Digest, Digest, Digest, uuid.UUID) (Site, error) {
	return Site{}, errSiteUnavailable
}
func openSite(string, Config, bool) (*Store, error) { return nil, errSiteUnavailable }
