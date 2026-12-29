// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/worker"
)

type mtcSQLCheckpointStore struct {
	store    *db.DB
	config   *config.Config
	journal  worker.Log
	view     worker.SigningView
	guard    transport.GuardClient
	mirror   transport.MirrorClient
	roleWire []byte
}

var _ worker.FencedCheckpointStore = (*mtcSQLCheckpointStore)(nil)

func newMTCSQLCheckpointStore(store *db.DB, cfg *config.Config,
	journal worker.Log, view worker.SigningView,
	guard transport.GuardClient, mirror transport.MirrorClient,
	expectedRoleWire []byte,
) (worker.FencedCheckpointStore, error) {
	if store == nil || cfg == nil || cfg.MTC == nil ||
		isNilService(journal) || isNilService(view) ||
		guard.RPC == nil || mirror.RPC == nil ||
		!journal.FencedCheckpointsReady() || len(expectedRoleWire) == 0 ||
		len(expectedRoleWire) > 4096 {
		return nil, errMTCSQLCheckpointProof
	}
	return &mtcSQLCheckpointStore{
		store: store, config: cfg, journal: journal, view: view,
		guard: guard, mirror: mirror,
		roleWire: append([]byte(nil), expectedRoleWire...),
	}, nil
}

func (s *mtcSQLCheckpointStore) LatestConfirmed(ctx context.Context) (
	checkpoint.State, bool, error,
) {
	if s == nil || s.store == nil || ctx == nil || ctx.Err() != nil {
		return checkpoint.State{}, false, errMTCSQLCheckpointProof
	}
	head, err := s.journal.Published()
	if err != nil {
		return checkpoint.State{}, false, err
	}
	record, found, err := s.store.ReadMTCSQLConfirmedCheckpointForOrigin(authorityRoleTable, head.Origin)
	if err != nil || !found {
		return checkpoint.State{}, false, err
	}
	state := checkpoint.State{
		Origin: record.Origin, Size: record.Size, Root: record.Root,
	}
	if err := state.Validate(); err != nil {
		return checkpoint.State{}, false, err
	}
	return state, true, nil
}

func (s *mtcSQLCheckpointStore) AssertNoActiveEffect(
	ctx context.Context,
) error {
	if s == nil || s.store == nil || ctx == nil || ctx.Err() != nil {
		return errMTCSQLCheckpointProof
	}
	return s.store.AssertNoActiveMTCSQLEffect(authorityRoleTable)
}

func (s *mtcSQLCheckpointStore) Confirm(ctx context.Context,
	prepared ledger.Prepared,
) error {
	if s == nil || ctx == nil || ctx.Err() != nil {
		return errMTCSQLCheckpointProof
	}
	_, err := confirmMTCSQLCheckpoint(ctx, s.store, s.config,
		s.journal, s.view, s.guard, s.mirror, s.roleWire, prepared)
	return err
}
