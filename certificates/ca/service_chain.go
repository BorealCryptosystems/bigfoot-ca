// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

// ServiceChainVersion identifies the exact leaf-first DER sequence currently
// selected for fresh handshakes, including order and boundaries. The digest
// changes on renewal and is independent of client certificate policy. It is
// neither a trust anchor nor proof of validity. No renewal is triggered.
func (r *TLSRenewer) ServiceChainVersion() ([sha256.Size]byte, error) {
	var version [sha256.Size]byte
	if r == nil {
		return version, errors.New("service listener absent")
	}
	r.renewMutex.RLock()
	defer r.renewMutex.RUnlock()
	if r.cert == nil || len(r.cert.Certificate) == 0 || composite.CheckTransportChain(r.cert.Certificate) != nil {
		return version, errors.New("service chain unavailable")
	}
	h := sha256.New()
	h.Write([]byte("bigfoot/service-chain/v1\x00"))
	for _, der := range r.cert.Certificate {
		var size [8]byte
		binary.BigEndian.PutUint64(size[:], uint64(len(der)))
		h.Write(size[:])
		h.Write(der)
	}
	copy(version[:], h.Sum(nil))
	return version, nil
}
