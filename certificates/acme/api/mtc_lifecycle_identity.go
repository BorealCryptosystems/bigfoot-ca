// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"crypto/x509"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
)

// canonicalMTCPrevious extracts the common issuance identity of standalone
// and landmark-relative encodings. The caller must first validate the exact
// DER using the corresponding MTC trust path; a serial alone grants no trust.
func canonicalMTCPrevious(previous *x509.Certificate, caID []byte,
	logNumber uint16,
) (caIdentity, origin string, index uint64, err error) {
	if previous == nil || previous.SerialNumber == nil ||
		previous.SerialNumber.Sign() <= 0 ||
		previous.SerialNumber.BitLen() > 64 || logNumber == 0 {
		return "", "", 0, errors.New("invalid MTC issuance identity")
	}
	serial := previous.SerialNumber.Uint64()
	if uint16(serial>>48) != logNumber {
		return "", "", 0, errors.New("MTC certificate belongs to another log")
	}
	caIdentity, err = certificate.Name(caID)
	if err != nil {
		return "", "", 0, err
	}
	origin, err = certificate.LogOrigin(caID, logNumber)
	if err != nil {
		return "", "", 0, err
	}
	return caIdentity, origin, serial & (1<<48 - 1), nil
}
