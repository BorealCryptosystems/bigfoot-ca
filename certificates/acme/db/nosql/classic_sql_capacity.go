// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"errors"
	"fmt"

	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
)

type classicSQLValueCapacityChecker interface {
	EnsureClassicSQLValueCapacity(table []byte, requiredBytes int,
		migrate bool) error
	VerifyACMESQLTransportCapacity(maxValueBytes int) error
}

// The signed result stores a DER chain as base64 JSON. The certificate table
// stores the same chain as PEM bytes inside JSON, which adds a second base64
// layer and framing. Two MiB covers that encoding of the bounded one MiB
// result record; the publishing transaction checks the actual encoded size.
const maxClassicSQLCertificateRecordBytes = 2 << 20

// ClassicSQLACMEValueRequirements is shared by service preflight and the
// pinned, offline initialization session. It returns a fresh slice so callers
// cannot mutate the stored table names or capacity policy.
func ClassicSQLACMEValueRequirements() []authoritydb.SQLValueRequirement {
	return []authoritydb.SQLValueRequirement{
		{Table: append([]byte(nil), accountTable...), RequiredBytes: maxClassicSQLAccountRecordBytes},
		{Table: append([]byte(nil), authzTable...), RequiredBytes: maxClassicSQLAuthorizationRecordBytes},
		{Table: append([]byte(nil), orderCoreV3Table...), RequiredBytes: maxOrderV3CoreBytes},
		{Table: append([]byte(nil), orderStateV3Table...), RequiredBytes: maxOrderV3StateBytes},
		{Table: append([]byte(nil), orderLifecycleV3Table...), RequiredBytes: maxOrderV3DetailBytes},
		{Table: append([]byte(nil), orderProblemV3Table...), RequiredBytes: maxOrderV3DetailBytes},
		{Table: append([]byte(nil), accountOrderPageV3Table...), RequiredBytes: maxOrderV3IndexBytes},
		{Table: append([]byte(nil), authorizationOrderV3Table...), RequiredBytes: maxAuthorizationOrderValueBytes},
		{Table: append([]byte(nil), orderV3MetaTable...), RequiredBytes: maxOrderV3QuotaRecordBytes},
		{Table: append([]byte(nil), orderV3AccountQuotaTable...), RequiredBytes: maxOrderV3QuotaRecordBytes},
		{Table: append([]byte(nil), orderV3ProofReservationTable...), RequiredBytes: maxOrderV3QuotaRecordBytes},
		{Table: append([]byte(nil), orderV3ProvisionerRateTable...), RequiredBytes: maxOrderV3QuotaRecordBytes},
		{Table: append([]byte(nil), classicFinalizationTable...), RequiredBytes: maxClassicSQLIntentRecordBytes},
		{Table: append([]byte(nil), classicFinalizationSerialTable...), RequiredBytes: classicOwnerRecordLimit},
		{Table: append([]byte(nil), classicFinalizationResultTable...), RequiredBytes: maxClassicSQLResultRecordBytes},
		{Table: append([]byte(nil), classicFinalizationStartedTable...), RequiredBytes: maxClassicExternalStartRecordBytes},
		{Table: append([]byte(nil), classicFinalizationBarrierTable...), RequiredBytes: classicBarrierRecordLimit},
		{Table: append([]byte(nil), classicFinalizationOwnerTable...), RequiredBytes: classicOwnerRecordLimit},
		{Table: append([]byte(nil), slhFinalizationTable...), RequiredBytes: maxSLHIntentRecordBytes},
		{Table: append([]byte(nil), slhFinalizationSerialTable...), RequiredBytes: 255},
		{Table: append([]byte(nil), slhFinalizationResultTable...), RequiredBytes: maxSLHResultRecordBytes},
		{Table: append([]byte(nil), certTable...), RequiredBytes: maxClassicSQLCertificateRecordBytes},
		{Table: append([]byte(nil), certBySerialTable...), RequiredBytes: classicOwnerRecordLimit},
	}
}

// EnsureClassicSQLACMECapacity checks physical SQL columns used by finalizing
// an ACME order. It is called offline with migrate=true, and again at service
// startup with migrate=false before accepting any signature. The CA store has
// a separate preflight because Authority may select adminDB or AuthDB.
func (db *DB) EnsureClassicSQLACMECapacity(migrate bool) error {
	if db == nil || db.db == nil || !db.sqlShared {
		return errors.New("classic SQL value capacity is unavailable")
	}
	checker, ok := db.db.(classicSQLValueCapacityChecker)
	if !ok {
		return errors.New("classic SQL store cannot inspect value capacity")
	}
	if err := checker.VerifyACMESQLTransportCapacity(
		maxOrderV3CoreBytes); err != nil {
		return fmt.Errorf("classic SQL transport policy: %w", err)
	}
	for _, requirement := range ClassicSQLACMEValueRequirements() {
		if err := checker.EnsureClassicSQLValueCapacity(requirement.Table,
			requirement.RequiredBytes, migrate); err != nil {
			return fmt.Errorf("classic SQL table %s lacks capacity: %w",
				requirement.Table, err)
		}
	}
	return nil
}
