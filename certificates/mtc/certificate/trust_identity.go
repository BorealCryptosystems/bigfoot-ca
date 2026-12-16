// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
)

func appendLengthAndBytes(destination, value []byte) []byte {
	var length [8]byte
	binary.BigEndian.PutUint64(length[:], uint64(len(value)))
	destination = append(destination, length[:]...)
	return append(destination, value...)
}

// TrustStateIdentity binds a durable MTC relying-party state to the exact CA
// ID, log number, mirror ID and both cosigner public keys. A changed key pair
// requires a new log trust state, never silent reuse of an old high-water file.
func TrustStateIdentity(trust Trust) (string, error) {
	if err := trust.validate(); err != nil {
		return "", err
	}
	origin, err := LogOrigin(trust.CAID, trust.LogNumber)
	if err != nil {
		return "", err
	}
	var material []byte
	material = appendLengthAndBytes(material,
		[]byte("bigfoot-ca MTC trust state v1"))
	material = appendLengthAndBytes(material, trust.CAID)
	var logNumber [2]byte
	binary.BigEndian.PutUint16(logNumber[:], trust.LogNumber)
	material = appendLengthAndBytes(material, logNumber[:])
	material = appendLengthAndBytes(material, trust.MirrorID)
	material = appendLengthAndBytes(material, trust.CAPublic.Bytes())
	material = appendLengthAndBytes(material, trust.MirrorPublic.Bytes())
	digest := sha256.Sum256(material)
	return origin + "/" + hex.EncodeToString(digest[:]), nil
}
