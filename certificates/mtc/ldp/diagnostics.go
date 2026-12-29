// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ldp

import "errors"

var (
	// ErrServerBehind is an unauthenticated distribution-server declaration.
	// It permits trying the next approved endpoint, never changing trust state.
	ErrServerBehind = errors.New("LDP_SERVER_BEHIND")
	// The following checkpoint diagnoses require prior quorum authentication.
	ErrCheckpointOlder      = errors.New("LDP_CHECKPOINT_OLDER")
	ErrCheckpointDivergence = errors.New("LDP_CHECKPOINT_DIVERGENCE")
	ErrContinuityMissing    = errors.New("LDP_CONTINUITY_MISSING")
	ErrContinuityInvalid    = errors.New("LDP_CONTINUITY_INVALID")
)
