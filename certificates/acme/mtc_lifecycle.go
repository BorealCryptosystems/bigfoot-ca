// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package acme

import "strings"

// MTCLifecycleBinding is the durable identity of one proved lifecycle
// issuance. PreviousIndex zero is valid. PreviousDER is deliberately absent:
// a standalone and a landmark-relative certificate can be two encodings of
// the same log entry; the proof still verifies the exact DER presented.
type MTCLifecycleBinding struct {
	Version        int      `json:"version"`
	Operation      string   `json:"operation"`
	CAIdentity     string   `json:"caIdentity"`
	PreviousOrigin string   `json:"previousOrigin"`
	PreviousIndex  uint64   `json:"previousIndex"`
	CSRHash        [32]byte `json:"csrHash"`
}

func (binding *MTCLifecycleBinding) Valid() bool {
	return binding != nil && binding.Version == 1 &&
		(binding.Operation == "renew" || binding.Operation == "rekey") &&
		strings.HasPrefix(binding.CAIdentity, "oid/1.3.6.1.4.1.") &&
		strings.HasPrefix(binding.PreviousOrigin,
			binding.CAIdentity+".0.") &&
		binding.PreviousIndex < 1<<48 &&
		binding.CSRHash != [32]byte{}
}
