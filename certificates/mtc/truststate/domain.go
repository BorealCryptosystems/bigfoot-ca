// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import "math"

// domain persists one side of the trust policy and anti-rollback state. The
// Store owns validation and the order of transitions across the two domains.
type domain interface {
	initialize(identity, role string, existing bool) error
	readRecord(maxBytes int, payload bool) (Snapshot, bool, error)
	writeRecord(previous Snapshot, found bool, next Snapshot, payload bool) error
	readCheckpoint() (Checkpoint, bool, error)
	writeCheckpoint(previous Checkpoint, found bool, next Checkpoint) error
	readCRL() (CRLHighWater, bool, error)
	writeCRL(previous CRLHighWater, found bool, next CRLHighWater) error
	Close() error
}

func readRecord(d domain, maxBytes int, payload bool) (Snapshot, bool, error) {
	return d.readRecord(maxBytes, payload)
}

func writeRecordExpected(d domain, previous Snapshot, found bool,
	next Snapshot, payload bool,
) error {
	return d.writeRecord(previous, found, next, payload)
}

func writeRecord(d domain, next Snapshot, payload bool) error {
	previous, found, err := d.readRecord(math.MaxInt-40, payload)
	if err != nil {
		return err
	}
	return d.writeRecord(previous, found, next, payload)
}

func readCheckpoint(d domain) (Checkpoint, bool, error) {
	return d.readCheckpoint()
}

func writeCheckpoint(d domain, previous Checkpoint, found bool,
	next Checkpoint,
) error {
	return d.writeCheckpoint(previous, found, next)
}

func readCRLHighWater(d domain) (CRLHighWater, bool, error) {
	return d.readCRL()
}

func writeCRLHighWaterExpected(d domain, previous CRLHighWater, found bool,
	next CRLHighWater,
) error {
	return d.writeCRL(previous, found, next)
}

func writeCRLHighWater(d domain, next CRLHighWater) error {
	previous, found, err := d.readCRL()
	if err != nil {
		return err
	}
	return d.writeCRL(previous, found, next)
}
