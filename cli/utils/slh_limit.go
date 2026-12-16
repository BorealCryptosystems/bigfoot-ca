// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package utils

import (
	"errors"
	"math"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/urfave/cli"
)

// DefaultSLHMaxBytes is the default aggregate input or response ceiling in
// bytes. It is a maximum, not a preallocation. The per-object DER ceiling
// remains 36 MiB, as in the CA.
const DefaultSLHMaxBytes int64 = 208 << 20

// SLHMaxBytes returns the aggregate SLH CLI input ceiling in bytes from ctx.
// A nil context or absent flag selects DefaultSLHMaxBytes. Explicit values
// must be positive and leave room for the sentinel byte used by bounded
// readers; invalid values return an error before an input is read. This
// limit does not preallocate memory, but raising it permits larger reads.
func SLHMaxBytes(ctx *cli.Context) (int64, error) {
	if ctx == nil || !ctx.GlobalIsSet("slh-max-bytes") {
		return DefaultSLHMaxBytes, nil
	}
	limit := ctx.GlobalInt64("slh-max-bytes")
	if limit <= 0 || limit == math.MaxInt64 {
		return 0, errors.New("--slh-max-bytes must be positive and permit a sentinel byte")
	}
	return limit, nil
}

// SLHDERLimits returns the DER size, depth and element budgets for one RFC
// 9909 object. The caller must provide a positive aggregate byte ceiling;
// the returned per-object size is capped at the CA's 36 MiB DER ceiling.
func SLHDERLimits(total int64) composite.DERLimits {
	if total > CompositeDERMaxBytes {
		total = CompositeDERMaxBytes
	}
	return composite.DERLimits{MaxBytes: int(total), MaxDepth: 32, MaxElements: 10000}
}
