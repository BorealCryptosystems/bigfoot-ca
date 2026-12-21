// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
)

// ReconcileClassicExternalACMEOrder resumes only the durable result of an
// already engaged external signing operation. It opens storage without a CA
// listener, authority, key manager, or signer. The operator must stop other
// writers and ensure a consistent backup before invoking it.
func ReconcileClassicExternalACMEOrder(ctx context.Context,
	cfg *config.Config, orderID string,
) (err error) {
	if ctx == nil || ctx.Err() != nil || cfg == nil || cfg.DB == nil ||
		!validOfflineOrderID(orderID) {
		return errors.New("offline external reconciliation input is invalid")
	}
	var localPathBefore os.FileInfo
	if !isSQLAuthorityStore(cfg.DB) {
		switch strings.ToLower(cfg.DB.Type) {
		case "bbolt", "badger", "badgerv1", "badgerv2":
		default:
			return errors.New("offline external reconciliation needs a persistent authority store")
		}
		var checkErr error
		localPathBefore, checkErr = checkLocalSLHIndexStorePath(
			cfg.DB.DataSource)
		if checkErr != nil {
			return checkErr
		}
	}
	role, err := configuredAuthorityRole(cfg, &options{})
	if err != nil || role.Role != string(classicAuthorityRole) {
		return errors.New("offline external reconciliation requires a classic authority role")
	}
	role.Version = 3
	expectedRole, err := json.Marshal(role)
	if err != nil {
		return errors.New("configured authority role cannot be encoded")
	}
	store, err := db.OpenForRole(cfg.DB)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, store.Shutdown()) }()
	if localPathBefore != nil &&
		!sameLocalAuthorityPath(cfg.DB.DataSource, localPathBefore) {
		return errors.New("local authority path changed during open")
	}
	actualRole, err := store.GetBounded(authorityRoleTable,
		authorityRoleKey, 4096)
	if err != nil || !bytes.Equal(actualRole, expectedRole) {
		return errors.New("durable authority role differs from classic v3 configuration")
	}
	if err := acmeNoSQL.CheckOrderV3Marker(store); err != nil {
		return err
	}
	acmeStore, err := acmeNoSQL.New(store)
	if err != nil {
		return err
	}
	order, err := acmeStore.ReconcileClassicExternalOrder(ctx, orderID)
	if err != nil {
		return err
	}
	if order == nil || order.Status != acme.StatusValid {
		return errors.New("external reconciliation did not reach a valid order")
	}
	return nil
}

func sameLocalAuthorityPath(path string, before os.FileInfo) bool {
	after, err := os.Lstat(path)
	return err == nil && before != nil && os.SameFile(before, after) &&
		before.Mode().Type() == after.Mode().Type()
}

func validOfflineOrderID(id string) bool {
	if len(id) == 0 || len(id) > 64 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			c >= '0' && c <= '9' || c == '-' || c == '_' {
			continue
		}
		return false
	}
	return true
}
