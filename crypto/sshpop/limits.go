// Copyright 2026 BorealCryptosystems. Licensed under Apache-2.0.

package sshpop

import (
	"encoding/json"
	"errors"
	"math"
)

// DefaultCertificateLimit is twice an observed 10,309-byte SSH composite
// certificate signed by a composite CA, rounded up to a KiB.
// It is a maximum, not an allocation or a promise about future configuration.
const DefaultCertificateLimit int64 = 21 << 10

const maxSignatureBytes int64 = 4733

// MaxTokenBytes derives a conservative compact-JWS bound when both the raw
// certificate and claims JSON are bounded by certificateLimit.
func MaxTokenBytes(certificateLimit int64) (int64, error) {
	if certificateLimit <= 0 || certificateLimit > (math.MaxInt64-16384)/8 {
		return 0, errors.New("invalid SSH composite certificate limit")
	}
	h, err := json.Marshal(header{Algorithm: Algorithm44, Type: "JWT",
		KeyID: "SHA256:0123456789012345678901234567890123456789012"})
	if err != nil {
		return 0, err
	}
	certB64 := 4 * ((certificateLimit + 2) / 3)
	headerB64 := 4 * ((int64(len(h)) + certB64 + 2) / 3)
	claimsB64 := 4 * ((certificateLimit + 2) / 3)
	signatureB64 := 4 * ((maxSignatureBytes + 2) / 3)
	tokenBytes := headerB64 + 1 + claimsB64 + 1 + signatureB64
	if tokenBytes > int64(int(^uint(0)>>1)) {
		return 0, errors.New("SSH composite limit exceeds platform address space")
	}
	return tokenBytes, nil
}
