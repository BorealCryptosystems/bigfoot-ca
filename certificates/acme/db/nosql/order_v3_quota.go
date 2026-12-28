// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

const maxOrderV3QuotaRecordBytes = 1024
const defaultOrderV3Retention = 30 * 24 * time.Hour

var orderV3QuotaPolicyKey = []byte("quota-policy")

// OrderV3Limits is a deployment policy, not an RFC limit. StoredBytes charges
// serialized order records and a conservative proof reservation. Certificates,
// CA registers, replay ledgers and physical store overhead are separate.
// Zero capacity and rate ceilings disable those respective checks for private
// deployments.
// Public deployments must set effective ceilings before exposure.
type OrderV3Limits struct {
	MaxActivePerAccount        uint64
	MaxStoredBytesPerAccount   uint64
	MaxNewPerAccountWindow     uint64
	MaxNewPerProvisionerWindow uint64
	NewOrderWindow             time.Duration
	InvalidRetention           time.Duration
	ValidMinimumRetention      time.Duration
}

func (limits OrderV3Limits) validate() error {
	if limits.InvalidRetention < 0 ||
		limits.ValidMinimumRetention < 0 ||
		limits.ValidMinimumRetention != 0 &&
			limits.ValidMinimumRetention < defaultOrderV3Retention ||
		(limits.MaxNewPerAccountWindow != 0 ||
			limits.MaxNewPerProvisionerWindow != 0) &&
			limits.NewOrderWindow < time.Second ||
		limits.NewOrderWindow < 0 {
		return errors.New("invalid ACME order quota or retention policy")
	}
	return nil
}

func orderV3PolicyWire(limits OrderV3Limits) ([]byte, error) {
	if err := limits.validate(); err != nil {
		return nil, err
	}
	if limits.InvalidRetention == 0 {
		limits.InvalidRetention = defaultOrderV3Retention
	}
	if limits.ValidMinimumRetention == 0 {
		limits.ValidMinimumRetention = defaultOrderV3Retention
	}
	return marshalOrderJSON(limits, maxOrderV3QuotaRecordBytes)
}

// SetOrderV3Limits establishes the deployment policy at startup. If another
// instance already established a different policy, startup fails closed.
func (db *DB) SetOrderV3Limits(limits OrderV3Limits) error {
	if db == nil || db.db == nil {
		return errors.New("invalid ACME order quota or retention policy")
	}
	encoded, err := orderV3PolicyWire(limits)
	if err != nil {
		return err
	}
	getter, ok := db.db.(boundedPointGetter)
	if !ok {
		return errors.New("bounded ACME order policy reads are unavailable")
	}
	prior, err := getter.GetBounded(orderV3MetaTable,
		orderV3QuotaPolicyKey, maxOrderV3QuotaRecordBytes)
	if nosql.IsErrNotFound(err) {
		tx := new(database.Tx)
		tx.Cmp(orderV3MetaTable, orderV3CompleteKey, orderV3CompleteValue)
		tx.Cmp(orderV3MetaTable, orderV3QuotaPolicyKey, nil)
		tx.Set(orderV3MetaTable, orderV3QuotaPolicyKey, encoded)
		if err := db.db.Update(tx); err != nil {
			prior, err = getter.GetBounded(orderV3MetaTable,
				orderV3QuotaPolicyKey, maxOrderV3QuotaRecordBytes)
			if err != nil || !bytes.Equal(prior, encoded) {
				return errors.New("ACME order policy commit is uncertain")
			}
		}
	} else if err != nil || !bytes.Equal(prior, encoded) {
		return errors.New("ACME order policy differs from durable SQL policy")
	}
	return nil
}

func (db *DB) readOrderV3Limits() (OrderV3Limits, []byte, error) {
	return db.readOrderV3LimitsContext(context.Background())
}

func (db *DB) readOrderV3LimitsContext(ctx context.Context) (OrderV3Limits, []byte, error) {
	if db == nil || db.db == nil {
		return OrderV3Limits{}, nil, errors.New("ACME order policy store is unavailable")
	}
	getter := contextBoundedPointView{
		ctx:   ctx,
		store: db,
	}
	wire, err := getter.GetBounded(orderV3MetaTable,
		orderV3QuotaPolicyKey, maxOrderV3QuotaRecordBytes)
	if err != nil {
		return OrderV3Limits{}, nil, err
	}
	var limits OrderV3Limits
	if canonicalOrderJSON(wire, &limits, maxOrderV3QuotaRecordBytes) != nil ||
		limits.validate() != nil || limits.InvalidRetention <= 0 ||
		limits.ValidMinimumRetention < defaultOrderV3Retention {
		return OrderV3Limits{}, nil, errors.New("invalid durable ACME order policy")
	}
	return limits, wire, nil
}

type orderV3AccountQuota struct {
	Version     int       `json:"version"`
	AccountID   string    `json:"accountID"`
	Scope       string    `json:"scope"`
	Active      uint64    `json:"active"`
	StoredBytes uint64    `json:"storedBytes"`
	WindowStart time.Time `json:"windowStart,omitempty"`
	WindowCount uint64    `json:"windowCount"`
}

type orderV3ProvisionerRate struct {
	Version       int       `json:"version"`
	ProvisionerID string    `json:"provisionerID"`
	Scope         string    `json:"scope"`
	WindowStart   time.Time `json:"windowStart"`
	WindowCount   uint64    `json:"windowCount"`
}

func orderV3Scope(order *dbOrder) string {
	if order.PoP != nil {
		return "pop"
	}
	return "acme"
}

func orderV3AccountQuotaKey(accountID, scope string) ([]byte, error) {
	if !validAccountOrderID(accountID) ||
		(scope != "acme" && scope != "pop") {
		return nil, errors.New("invalid ACME order quota identity")
	}
	key := make([]byte, 0, len(accountID)+1+len(scope))
	key = append(key, accountID...)
	key = append(key, '|')
	return append(key, scope...), nil
}

func orderV3ProvisionerRateKey(provisionerID, scope string) ([]byte, error) {
	if !validAccountOrderProvisionerID(provisionerID) ||
		(scope != "acme" && scope != "pop") {
		return nil, errors.New("invalid ACME provisioner rate identity")
	}
	digest := sha256.Sum256([]byte(provisionerID))
	key := make([]byte, 0, 1+len(digest))
	if scope == "pop" {
		key = append(key, 'P')
	} else {
		key = append(key, 'A')
	}
	return append(key, digest[:]...), nil
}

func addOrderV3Counter(value uint64, delta int64) (uint64, error) {
	if delta >= 0 {
		if uint64(delta) > ^uint64(0)-value {
			return 0, errors.New("ACME order quota counter overflow")
		}
		return value + uint64(delta), nil
	}
	if delta == -1<<63 || uint64(-delta) > value {
		return 0, errors.New("ACME order quota counter underflow")
	}
	return value - uint64(-delta), nil
}

type orderV3QuotaError struct {
	problem    *acme.Error
	retryAfter time.Duration
}

func (err *orderV3QuotaError) Error() string {
	return err.problem.Error()
}

func (err *orderV3QuotaError) Unwrap() error {
	return err.problem
}

func (err *orderV3QuotaError) RetryAfter() time.Duration {
	return err.retryAfter
}

func orderV3QuotaExceeded(detail string,
	retryAfter time.Duration,
) error {
	return &orderV3QuotaError{
		problem:    acme.NewError(acme.ErrorRateLimitedType, "%s", detail),
		retryAfter: retryAfter,
	}
}

// updateOrderV3QuotaTx compares and writes quota counters in the same store
// transaction as core, state and index. It counts serialized key/value bytes
// of order-owned records plus the durable proof reservation, including
// orphaned detail versions until cleanup.
// Global metadata, quota records, SQL pages, WAL and embedded-store overhead
// are outside this per-account counter and must be measured separately.
func (db *DB) updateOrderV3QuotaTx(tx *database.Tx,
	order *dbOrder, activeDelta, bytesDelta int64,
	created, enforceCapacity bool,
) error {
	return db.updateOrderV3QuotaTxContext(context.Background(), tx, order, activeDelta, bytesDelta, created, enforceCapacity)
}

func (db *DB) updateOrderV3QuotaTxContext(ctx context.Context, tx *database.Tx,
	order *dbOrder, activeDelta, bytesDelta int64,
	created, enforceCapacity bool,
) error {
	if db == nil || tx == nil || order == nil {
		return errors.New("invalid ACME order quota transaction")
	}
	limits, policyRaw, err := db.readOrderV3LimitsContext(ctx)
	if err != nil {
		return err
	}
	if len(order.policyRaw) != 0 && !bytes.Equal(order.policyRaw, policyRaw) {
		return errors.New("ACME order policy changed during transition")
	}
	var rateNow time.Time
	if created && (limits.MaxNewPerAccountWindow != 0 ||
		limits.MaxNewPerProvisionerWindow != 0) {
		// SQL decisions use the database clock. ServerNow applies the SQL
		// driver's configured operation timeout in addition to the caller context.
		// The transaction asserts that its locked decision remains in the
		// same window before the first data Set. Absent-row comparisons may
		// reserve transactional placeholders, rolled back on failed assertions.
		rateNow, err = db.orderNow(ctx)
		if err != nil {
			return err
		}
	}
	tx.Cmp(orderV3MetaTable, orderV3QuotaPolicyKey, policyRaw)
	scope := orderV3Scope(order)
	key, err := orderV3AccountQuotaKey(order.AccountID, scope)
	if err != nil {
		return err
	}
	getter := contextBoundedPointView{
		ctx:   ctx,
		store: db,
	}
	prior, err := getter.GetBounded(orderV3AccountQuotaTable,
		key, maxOrderV3QuotaRecordBytes)
	quota := orderV3AccountQuota{
		Version: 3, AccountID: order.AccountID, Scope: scope,
	}
	if err == nil {
		if canonicalOrderJSON(prior, &quota,
			maxOrderV3QuotaRecordBytes) != nil ||
			quota.Version != 3 || quota.AccountID != order.AccountID ||
			quota.Scope != scope {
			return errors.New("invalid ACME order quota record")
		}
	} else if !nosql.IsErrNotFound(err) {
		return err
	} else {
		prior = nil
	}
	quota.Active, err = addOrderV3Counter(quota.Active, activeDelta)
	if err != nil {
		return err
	}
	quota.StoredBytes, err = addOrderV3Counter(quota.StoredBytes, bytesDelta)
	if err != nil {
		return err
	}
	if enforceCapacity && limits.MaxActivePerAccount != 0 &&
		quota.Active > limits.MaxActivePerAccount {
		return orderV3QuotaExceeded("ACME account active order limit exceeded", 0)
	}
	if enforceCapacity && limits.MaxStoredBytesPerAccount != 0 &&
		quota.StoredBytes > limits.MaxStoredBytesPerAccount {
		return orderV3QuotaExceeded("ACME account stored order limit exceeded", 0)
	}
	if created && limits.MaxNewPerAccountWindow != 0 {
		start := rateNow.Truncate(limits.NewOrderWindow)
		if start.Before(quota.WindowStart) {
			return errors.New("ACME account order rate clock moved backward")
		}
		if start.After(quota.WindowStart) {
			quota.WindowStart = start
			quota.WindowCount = 0
		}
		if quota.WindowCount >= limits.MaxNewPerAccountWindow {
			return orderV3QuotaExceeded("ACME account new-order rate exceeded",
				start.Add(limits.NewOrderWindow).Sub(rateNow))
		}
		quota.WindowCount++
	}
	encoded, err := marshalOrderJSON(quota, maxOrderV3QuotaRecordBytes)
	if err != nil {
		return err
	}
	tx.Cmp(orderV3AccountQuotaTable, key, prior)
	var provisionerKey, provisionerPrior, provisionerEncoded []byte
	if created && limits.MaxNewPerProvisionerWindow != 0 {
		provisionerKey, provisionerPrior, provisionerEncoded, err =
			prepareOrderV3ProvisionerRate(getter, order,
				limits, scope, rateNow)
		if err != nil {
			return err
		}
		tx.Cmp(orderV3ProvisionerRateTable,
			provisionerKey, provisionerPrior)
	}
	if db.sqlShared && !rateNow.IsZero() {
		start := rateNow.Truncate(limits.NewOrderWindow)
		tx.AssertAtOrAfterServerTime(start)
		tx.AssertBeforeServerTime(start.Add(limits.NewOrderWindow))
	}
	tx.Set(orderV3AccountQuotaTable, key, encoded)
	if provisionerEncoded != nil {
		tx.Set(orderV3ProvisionerRateTable,
			provisionerKey, provisionerEncoded)
	}
	return nil
}

func prepareOrderV3ProvisionerRate(
	getter boundedPointGetter, order *dbOrder, limits OrderV3Limits,
	scope string, rateNow time.Time,
) (key, prior, encoded []byte, err error) {
	key, err = orderV3ProvisionerRateKey(order.ProvisionerID, scope)
	if err != nil {
		return nil, nil, nil, err
	}
	prior, err = getter.GetBounded(orderV3ProvisionerRateTable,
		key, maxOrderV3QuotaRecordBytes)
	start := rateNow.Truncate(limits.NewOrderWindow)
	rate := orderV3ProvisionerRate{
		Version: 3, ProvisionerID: order.ProvisionerID,
		Scope: scope, WindowStart: start,
	}
	if err == nil {
		if canonicalOrderJSON(prior, &rate,
			maxOrderV3QuotaRecordBytes) != nil ||
			rate.Version != 3 || rate.ProvisionerID != order.ProvisionerID ||
			rate.Scope != scope {
			return nil, nil, nil, errors.New("invalid ACME provisioner rate record")
		}
		if start.Before(rate.WindowStart) {
			return nil, nil, nil, errors.New("ACME provisioner order rate clock moved backward")
		}
		if start.After(rate.WindowStart) {
			rate.WindowStart = start
			rate.WindowCount = 0
		}
	} else if !nosql.IsErrNotFound(err) {
		return nil, nil, nil, err
	} else {
		prior = nil
	}
	if rate.WindowCount >= limits.MaxNewPerProvisionerWindow {
		return nil, nil, nil, orderV3QuotaExceeded(
			"ACME provisioner new-order rate exceeded",
			start.Add(limits.NewOrderWindow).Sub(rateNow))
	}
	rate.WindowCount++
	encoded, err = marshalOrderJSON(rate, maxOrderV3QuotaRecordBytes)
	if err != nil {
		return nil, nil, nil, err
	}
	return key, prior, encoded, nil
}
