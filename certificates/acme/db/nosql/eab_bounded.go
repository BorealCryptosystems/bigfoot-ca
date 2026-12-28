// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

const maxEABIndexIDBytes = 255

// This is the capacity of MySQL's existing BLOB value column. It is a
// logical limit for every supported ACME store, measured after JSON encoding.
const maxEABRecordBytes = 65535
