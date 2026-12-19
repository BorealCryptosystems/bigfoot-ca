// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

// MaxSQLCRLDERBytes leaves room for the base64 DER and CRL metadata within
// the four MiB SQL JSON record. The issuer applies this cap before signing.
const MaxSQLCRLDERBytes = 3_144_960
