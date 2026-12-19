// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package acme

import (
	"crypto/x509"
	"encoding/base64"
	"errors"
	"math/big"
	"strings"
	"time"
)

const maxARIIdentifierLength = 512

// ARIIdentifier returns the RFC 9773 identifier for a certificate. The
// serial component is the value octets of the positive DER INTEGER, including
// a sign-preserving zero when needed.
func ARIIdentifier(cert *x509.Certificate) (string, error) {
	if cert == nil || cert.SerialNumber == nil || cert.SerialNumber.Sign() <= 0 ||
		len(cert.AuthorityKeyId) == 0 {
		return "", errors.New("certificate has no usable ARI identifier")
	}
	serial := cert.SerialNumber.Bytes()
	if serial[0]&0x80 != 0 {
		serial = append([]byte{0}, serial...)
	}
	identifier := base64.RawURLEncoding.EncodeToString(cert.AuthorityKeyId) + "." +
		base64.RawURLEncoding.EncodeToString(serial)
	if len(identifier) > maxARIIdentifierLength {
		return "", errors.New("certificate ARI identifier is too long")
	}
	return identifier, nil
}

// ParseARIIdentifier validates the canonical RFC 9773 path component and
// returns its AKI and positive serial. It rejects alternate encodings so
// equivalent certificates cannot acquire multiple resource identities.
func ParseARIIdentifier(value string) ([]byte, *big.Int, error) {
	if len(value) == 0 || len(value) > maxARIIdentifierLength ||
		strings.Count(value, ".") != 1 {
		return nil, nil, errors.New("invalid ARI identifier")
	}
	akiText, serialText, _ := strings.Cut(value, ".")
	aki, err := base64.RawURLEncoding.Strict().DecodeString(akiText)
	if err != nil || len(aki) == 0 ||
		base64.RawURLEncoding.EncodeToString(aki) != akiText {
		return nil, nil, errors.New("invalid ARI authority key identifier")
	}
	serialBytes, err := base64.RawURLEncoding.Strict().DecodeString(serialText)
	if err != nil || len(serialBytes) == 0 ||
		base64.RawURLEncoding.EncodeToString(serialBytes) != serialText ||
		serialBytes[0]&0x80 != 0 ||
		(len(serialBytes) > 1 && serialBytes[0] == 0 && serialBytes[1]&0x80 == 0) {
		return nil, nil, errors.New("invalid ARI serial")
	}
	serial := new(big.Int).SetBytes(serialBytes)
	if serial.Sign() <= 0 {
		return nil, nil, errors.New("invalid ARI serial")
	}
	return aki, serial, nil
}

// SuggestedRenewalWindow selects a deterministic window between two thirds
// and five sixths of the certificate validity interval. The CA's policy is
// deliberately stable across repeated public ARI reads.
func SuggestedRenewalWindow(cert *x509.Certificate) (time.Time, time.Time, error) {
	if cert == nil || !cert.NotBefore.Before(cert.NotAfter) {
		return time.Time{}, time.Time{}, errors.New("certificate validity is invalid")
	}
	validity := cert.NotAfter.Sub(cert.NotBefore)
	start := cert.NotBefore.Add((validity / 3) * 2)
	end := cert.NotBefore.Add((validity / 6) * 5)
	if !start.Before(end) || !end.Before(cert.NotAfter) {
		return time.Time{}, time.Time{}, errors.New("certificate validity is too short for ARI")
	}
	return start.UTC(), end.UTC(), nil
}
