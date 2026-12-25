// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package conversion

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmedb "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/smallstep/nosql"
)

// Old adapters must never see their authority role, writer marker or
// tables in this store. The protected archive contains ACME records,
// historical replay denials and related security evidence.
// The source format is retained inside a separate namespace so a later
// reader can use the native codecs without reinterpreting historical rows.
// A slash is a nested-bucket separator in the bbolt adapter.
const orderNamespace = "bigfoot-v4:"

func stageOrders(ctx context.Context, dir string, engine registry.Engine, snap *sourceSnapshot, resolutions []OrderResolution) (sum registry.Digest, err error) {
	if err := ctx.Err(); err != nil {
		return sum, err
	}
	if snap == nil || !snap.Limits.valid() || len(resolutions) != snap.Orders.count() {
		return sum, ErrOrderConflict
	}
	path := filepath.Join(dir, "acme-v4")
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		return sum, ErrOrderConflict
	}
	rows := make(sourceRows)
	for _, name := range acmedb.TableNames() {
		table := string(name)
		switch table {
		case "nonces", "wire_acme_dpop_token", "wire_acme_oidc_token":
			// Never carry bearer credentials or outstanding replay nonces.
			rows[table] = make(map[string][]byte)
		default:
			rows[table] = snap.Rows[table]
		}
	}
	// Bound EABs have no HMAC material. An outstanding enrollment secret
	// must be resolved by the operator before converting this authority.
	for _, value := range rows["acme_external_account_keys"] {
		var eab struct {
			Key       []byte
			AccountID string
		}
		if json.Unmarshal(value, &eab) != nil || len(eab.Key) != 0 || eab.AccountID == "" {
			return sum, ErrOrderUncertain
		}
	}
	if err := validateOrderDecisions(snap, resolutions); err != nil {
		return sum, err
	}
	work, err := os.MkdirTemp(dir, ".acme-offline-")
	if err != nil {
		return sum, ErrOrderConflict
	}
	defer func() {
		if os.RemoveAll(work) != nil {
			sum, err = registry.Digest{}, ErrOrderUncertain
		}
	}()
	temp := filepath.Join(work, "orders")
	if err := writeOrderTables(ctx, temp, engine, rows, "", resolutions); err != nil {
		return sum, err
	}
	actual, err := sourceReadRows(temp, engine, snap.Limits)
	if err != nil {
		return sum, ErrOrderConflict
	}
	if err = inspectStagedOrders(ctx, temp, engine, actual, resolutions); err != nil {
		return sum, err
	}
	if err = stageLegacySecurity(snap, actual); err != nil {
		return sum, err
	}
	if err = writeOrderTables(ctx, path, engine, actual, orderNamespace, nil); err != nil {
		return sum, err
	}
	sum = sourceInventory(Source{Format: orderNamespace, Engine: engine}, actual)
	if err = verifyOrders(ctx, dir, engine, sum, snap.Limits); err != nil {
		return registry.Digest{}, err
	}
	return sum, nil
}

func validateOrderDecisions(snap *sourceSnapshot, resolutions []OrderResolution) error {
	assigned := make(map[registry.Digest]bool)
	for _, r := range resolutions {
		if r.Action == OrderAssigned {
			assigned[r.Order] = true
		}
	}
	for _, table := range []string{"wire_acme_dpop_token", "wire_acme_oidc_token"} {
		for id := range snap.Rows[table] {
			if assigned[orderID(id)] {
				return ErrOrderUncertain
			}
		}
	}
	for i, r := range resolutions {
		old := snap.Orders.records[i].resolution
		if r.Order != old.Order || r.Account != old.Account || r.AccountRecord != old.AccountRecord ||
			r.Provisioner != old.Provisioner || r.Core != old.Core || r.State != old.State ||
			r.Revision != old.Revision || r.Replaces != old.Replaces || r.Predecessor != old.Predecessor ||
			r.Leaf != old.Leaf || r.Action == OrderSuspended ||
			r.Release != (r.Action == OrderInvalidated && snap.Orders.records[i].ownsReplacement) {
			return ErrOrderConflict
		}
	}
	return nil
}

func writeOrderTables(ctx context.Context, path string, engine registry.Engine, rows sourceRows, prefix string, resolutions []OrderResolution) (err error) {
	driver, err := nosql.New(string(engine), path, nosql.WithBadgerFileLoadingMode(nosql.BadgerFileIO))
	if err != nil {
		return ErrOrderConflict
	}
	defer func() {
		if driver.Close() != nil {
			err = ErrOrderUncertain
		}
	}()
	for table, entries := range rows {
		key := []byte(prefix + table)
		if driver.CreateTable(key) != nil {
			return ErrOrderConflict
		}
		for id, value := range entries {
			if err = ctx.Err(); err != nil {
				return err
			}
			if driver.Set(key, []byte(id), value) != nil {
				return ErrOrderConflict
			}
		}
	}
	if prefix != "" || len(resolutions) == 0 {
		return nil
	}
	db, err := acmedb.NewForExistingAuthority(&authoritydb.DB{DB: driver})
	if err != nil {
		return ErrOrderConflict
	}
	ids := make(map[registry.Digest]string, len(rows[orderCores]))
	for id := range rows[orderCores] {
		ids[orderID(id)] = id
	}
	for _, r := range resolutions {
		id := ids[r.Order]
		if r.Action == OrderInvalidated {
			if err := invalidateOrder(ctx, db, rows, id, r); err != nil {
				return err
			}
		}
	}
	return nil
}

// Work on a private, disposable database only. An interruption between the
// conditional state change and holder release cannot publish either half.
func invalidateOrder(ctx context.Context, db *acmedb.DB, rows sourceRows, id string, r OrderResolution) error {
	o, err := db.GetOrder(ctx, id)
	if err != nil || sha256.Sum256(rows[orderStates][id]) != r.State || o.Replaces != r.Replaces ||
		orderID(o.AccountID) != r.Account || orderID(o.ProvisionerID) != r.Provisioner {
		return ErrOrderConflict
	}
	switch {
	case o.Status == acme.StatusInvalid:
		// A previously invalid order may still hold the ARI reservation.
	case o.PoP != nil:
		if err := invalidatePoPOrder(ctx, db, rows, o); err != nil {
			return err
		}
	case o.Status == acme.StatusPending || o.Status == acme.StatusReady:
		o.Status = acme.StatusInvalid
		err = db.UpdateOrder(ctx, o)
	case o.Status == acme.StatusProcessing && rows[slhIntent][id] != nil:
		reservation, e := db.GetSLHFinalizationIntent(ctx, id)
		if e != nil {
			return ErrOrderConflict
		}
		_, err = db.AbortSLHBeforeSigning(ctx, reservation)
	case o.Status == acme.StatusProcessing && rows[classicIntent][id] != nil:
		var header struct{ Version int }
		if json.Unmarshal(rows[classicIntent][id], &header) != nil {
			return ErrOrderConflict
		}
		switch header.Version {
		case 1:
			_, err = db.AbortClassicLocalBeforeSigning(ctx, id)
		case 3:
			_, err = db.AbortClassicExternalBeforeSigning(ctx, id)
		default:
			return ErrOrderConflict
		}
	default:
		return ErrOrderConflict
	}
	if err != nil {
		return ErrOrderUncertain
	}
	if r.Release {
		if string(rows[orderHolders][o.Replaces]) != id || db.ReleaseOrderReplacement(ctx, id) != nil {
			return ErrOrderConflict
		}
	}
	return nil
}

func invalidatePoPOrder(ctx context.Context, db *acmedb.DB, rows sourceRows, o *acme.Order) error {
	meta := rows["acme_pop_metadata"]
	capacity, err := strconv.Atoi(strings.TrimPrefix(string(meta["slotCapacity"]), "v2:"))
	if err != nil {
		return ErrOrderConflict
	}
	// Embedded stores retain only slotCapacity. Reconstruct sufficient
	// read bounds from actual PoP records on this disposable copy. This
	// adapter only closes existing orders and cannot create new orders.
	largest := 1
	for _, core := range rows[orderCores] {
		var binding struct{ PoP json.RawMessage }
		if json.Unmarshal(core, &binding) != nil {
			return ErrOrderConflict
		}
		if len(binding.PoP) > 0 {
			largest = max(largest, len(core))
		}
	}
	perAccount := min(capacity, config.MaxPoPAccountOrders, config.PoPOrderWriteBudgetBytes/largest)
	if db.ConfigurePoP(capacity, perAccount, largest) != nil {
		return ErrOrderConflict
	}
	for _, id := range o.AuthorizationIDs {
		az, err := db.GetAuthorization(ctx, id)
		if err != nil || az.AccountID != o.AccountID {
			return ErrOrderConflict
		}
		if az.Identifier.Type == acme.PoP {
			az.Status = acme.StatusDeactivated
			if db.UpdateAuthorization(ctx, az) != nil {
				return ErrOrderUncertain
			}
			return nil
		}
	}
	return ErrOrderConflict
}

func inspectStagedOrders(ctx context.Context, path string, engine registry.Engine, rows sourceRows, expected []OrderResolution) (err error) {
	db, err := nosql.New(string(engine), path, nosql.WithBadgerFileLoadingMode(nosql.BadgerFileIO))
	if err != nil {
		return ErrOrderConflict
	}
	defer func() {
		if db.Close() != nil {
			err = ErrOrderUncertain
		}
	}()
	actual, err := readOrders(ctx, db, rows)
	if err != nil || len(actual.records) != len(expected) {
		return ErrOrderConflict
	}
	for i, want := range expected {
		e := actual.records[i]
		r := e.resolution
		if r.Order != want.Order || r.Core != want.Core || r.AccountRecord != want.AccountRecord ||
			r.Leaf != want.Leaf || r.Predecessor != want.Predecessor || want.Release && e.ownsReplacement {
			return ErrOrderConflict
		}
		if want.Action == OrderInvalidated {
			if e.status != acme.StatusInvalid {
				return ErrOrderConflict
			}
		} else if r.State != want.State {
			return ErrOrderConflict
		}
	}
	return nil
}

func verifyOrders(ctx context.Context, dir string, engine registry.Engine, expected registry.Digest, limits SourceLimits) error {
	_, err := verifiedOrderRows(ctx, dir, engine, expected, limits)
	return err
}

// The caller owns the returned bounded snapshot. It contains private
// operational data and must never be included in the public report.
func verifiedOrderRows(ctx context.Context, dir string, engine registry.Engine, expected registry.Digest, limits SourceLimits) (archive sourceRows, err error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !limits.valid() || expected == (registry.Digest{}) {
		return nil, ErrOrderConflict
	}
	work, err := os.MkdirTemp(dir, ".verify-acme-")
	if err != nil {
		return nil, ErrOrderConflict
	}
	defer func() {
		if os.RemoveAll(work) != nil {
			archive, err = nil, ErrOrderUncertain
		}
	}()
	temp := filepath.Join(work, "copy")
	if _, err = copySealed(filepath.Join(dir, "acme-v4"), engine, limits, temp); err != nil {
		return nil, ErrOrderConflict
	}
	rows, err := sourceReadRows(temp, engine, limits)
	if err != nil {
		return nil, ErrOrderConflict
	}
	archive = make(sourceRows)
	for table, entries := range rows {
		name, ok := strings.CutPrefix(table, orderNamespace)
		if !ok || name == "" {
			return nil, ErrOrderConflict
		}
		archive[name] = entries
	}
	if sourceInventory(Source{Format: orderNamespace, Engine: engine}, archive) != expected {
		return nil, ErrOrderConflict
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	return archive, nil
}
