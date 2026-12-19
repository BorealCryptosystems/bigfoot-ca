// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"bytes"
	"encoding/asn1"
	"math/big"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/serialpolicy"
)

func TestCertificateSerialSkipsReservedClassicSQLRange(t *testing.T) {
	reserved := make([]byte, 20)
	reserved[3] = 1 // 2^128 in a 20-byte random draw.
	allowed := make([]byte, 20)
	allowed[19] = 7
	limits := DERLimits{MaxBytes: 64, MaxDepth: 1, MaxElements: 1}
	der, err := certificateSerialWithReader(nil, limits,
		bytes.NewReader(append(reserved, allowed...)))
	if err != nil {
		t.Fatal(err)
	}
	var serial *big.Int
	if rest, err := asn1.Unmarshal(der, &serial); err != nil ||
		len(rest) != 0 || serial.Int64() != 7 {
		t.Fatalf("generated serial did not skip reserved draw: %v", err)
	}
	if _, err := certificateSerialWithReader(nil, limits,
		bytes.NewReader(bytes.Repeat(reserved, 16))); err == nil {
		t.Fatal("repeated reserved draws were accepted")
	}
	if _, err := certificateSerialWithReader(new(big.Int).Lsh(big.NewInt(1), 128),
		limits, nil); err != nil {
		t.Fatal("explicit reserved serial must remain available to the dedicated SQL signer")
	}
	if serialpolicy.ReservedClassicSQL(serial) {
		t.Fatal("generated serial belongs to reserved interval")
	}
}
