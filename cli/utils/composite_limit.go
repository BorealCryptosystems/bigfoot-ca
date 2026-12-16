package utils

import (
	"errors"
	"math"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

// DefaultCompositeMaxBytes covers the bounded JSON lifecycle request and
// response with one transport-sized chain. It is a read ceiling, not a
// preallocation.
const DefaultCompositeMaxBytes int64 = 2 * composite.GoHTTPHeaderBytes

// CompositeDERMaxBytes matches the CA's composite DER parser.
const CompositeDERMaxBytes int64 = composite.MaxTransportChainDERBytes

// CompositePEMProbeBytes can classify one canonical maximum-size DER object.
const CompositePEMProbeBytes int64 = composite.MaxTransportPEMObjectBytes

// CompositeMaxBytes returns the operator's total input/response bound.
// Direct unit-test contexts without a global flag use the CLI default.
func CompositeMaxBytes(ctx *cli.Context) (int64, error) {
	if ctx == nil {
		return DefaultCompositeMaxBytes, nil
	}
	limit := ctx.GlobalInt64("composite-max-bytes")
	if limit == 0 && !ctx.GlobalIsSet("composite-max-bytes") {
		return DefaultCompositeMaxBytes, nil
	}
	if limit <= 0 || limit == math.MaxInt64 {
		return 0, errors.New("--composite-max-bytes must be positive and permit a sentinel byte")
	}
	return limit, nil
}

// CompositeDERLimits binds the per-object DER parser to the CA's bounds and the
// selected overall CLI input budget.
func CompositeDERLimits(maxBytes int64) composite.DERLimits {
	if maxBytes > CompositeDERMaxBytes {
		maxBytes = CompositeDERMaxBytes
	}
	return composite.DERLimits{
		MaxBytes: int(maxBytes), MaxDepth: 32, MaxElements: 10000,
	}
}
