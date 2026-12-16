// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"encoding/asn1"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
)

// isMLKEMCSR recognizes a KEM subject before X.509's signature parser runs.
// A KEM key cannot sign a CSR, so direct issuance must not reach Sign.
func isMLKEMCSR(der []byte) bool {
	var outer struct {
		Info      asn1.RawValue
		Algorithm asn1.RawValue
		Signature asn1.BitString
	}
	if rest, err := asn1.Unmarshal(der, &outer); err != nil ||
		len(rest) != 0 {
		return false
	}
	var info struct {
		Version    int
		Subject    asn1.RawValue
		PublicKey  asn1.RawValue
		Attributes asn1.RawValue `asn1:"optional,tag:0"`
	}
	if rest, err := asn1.Unmarshal(outer.Info.FullBytes, &info); err != nil ||
		len(rest) != 0 {
		return false
	}
	_, err := mlkem.ParseSPKI(info.PublicKey.FullBytes)
	return err == nil
}
