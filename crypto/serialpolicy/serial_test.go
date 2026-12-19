// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package serialpolicy

import (
	"math/big"
	"testing"
)

func TestReservedClassicSQLBoundaries(t *testing.T) {
	lower := new(big.Int).Lsh(big.NewInt(1), 128)
	upper := new(big.Int).Lsh(big.NewInt(1), 129)
	for _, test := range []struct {
		name   string
		serial *big.Int
		want   bool
	}{
		{"nil", nil, false},
		{"negative", big.NewInt(-1), false},
		{"below", new(big.Int).Sub(lower, big.NewInt(1)), false},
		{"lower", lower, true},
		{"upper minus one", new(big.Int).Sub(upper, big.NewInt(1)), true},
		{"upper", upper, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := ReservedClassicSQL(test.serial); got != test.want {
				t.Fatalf("reserved=%v, want %v", got, test.want)
			}
		})
	}
}
