// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package database

import "errors"

var (
	ErrMTCTrustKey   = errors.New("MTC trust comparison key is not permitted")
	ErrMTCTrustValue = errors.New("MTC trust comparison value exceeds its field bound")
)

// MTCTrustCompareLimit supplies the storage contract for locked comparison
// reads. Zero means an unrelated table, never an unknown trust key. Drivers
// must reject the error before querying and limit fetched bytes to limit+1.
// These bounds cover the wire formats, not the policy's smaller runtime limits.
func MTCTrustCompareLimit(bucket, key []byte) (int, error) {
	switch string(bucket) {
	case "bigfoot_mtc_generation_v1":
		switch string(key) {
		case "identity":
			return 32, nil
		case "role", "format":
			return 1, nil
		case "policy", "security":
			return MaxBoundedGetValueBytes, nil
		default:
			return 0, ErrMTCTrustKey
		}
	case "bigfoot_mtc_trust_v1":
		switch string(key) {
		case "identity":
			return 255, nil
		case "role":
			return 16, nil
		case "policy":
			return MaxBoundedGetValueBytes, nil
		case "checkpoint":
			return 40, nil
		case "crl":
			return 80, nil
		default:
			return 0, ErrMTCTrustKey
		}
	default:
		return 0, nil
	}
}

// ValidateMTCTrustComparison also covers absent-row reservations and inserts
// which can finish without reading an existing row. It performs no I/O.
func ValidateMTCTrustComparison(bucket, key []byte, values ...[]byte) error {
	limit, err := MTCTrustCompareLimit(bucket, key)
	if err != nil {
		return err
	}
	for _, value := range values {
		if limit > 0 && len(value) > limit {
			return ErrMTCTrustValue
		}
	}
	return nil
}
