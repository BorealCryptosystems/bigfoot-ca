// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import "github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"

// StandaloneGroupPattern describes the single-log landmark groups containing
// every standalone certificate of this CA: caID.2.{0-}.{0-}.
func StandaloneGroupPattern(caID []byte) ([]byte, error) {
	pattern, err := exactCAIDPattern(caID)
	if err != nil {
		return nil, err
	}
	pattern = append(pattern, 2, 2, 0, 0x80, 0, 0x80)
	return pattern, nil
}

// LandmarkPropertiesPEM describes one landmark-relative path: its individual
// ID caID.1.logNumber.landmarkNumber and the group caID.2.logNumber.{L-}.
func LandmarkPropertiesPEM(caID []byte, logNumber uint16,
	landmarkNumber uint64,
) ([]byte, error) {
	pattern, err := LandmarkGroupPattern(caID, logNumber, landmarkNumber)
	if err != nil {
		return nil, err
	}
	id, err := certificate.LandmarkTrustAnchorID(caID, logNumber,
		landmarkNumber)
	if err != nil {
		return nil, errInput
	}
	return CertificatePropertiesPEM(id, [][]byte{pattern})
}

// LandmarkGroupPattern describes the single-log groups containing one
// landmark-relative path: caID.2.logNumber.{landmarkNumber-}.
func LandmarkGroupPattern(caID []byte, logNumber uint16,
	landmarkNumber uint64,
) ([]byte, error) {
	pattern, err := exactCAIDPattern(caID)
	if err != nil || logNumber == 0 || landmarkNumber == 0 {
		return nil, errInput
	}
	logArc := appendBase128(nil, uint64(logNumber))
	landmarkArc := appendBase128(nil, landmarkNumber)
	pattern = append(pattern, 2, 2)
	pattern = append(pattern, logArc...)
	pattern = append(pattern, logArc...)
	pattern = append(pattern, landmarkArc...)
	pattern = append(pattern, 0x80)
	return pattern, nil
}

func exactCAIDPattern(caID []byte) ([]byte, error) {
	if _, err := certificate.Name(caID); err != nil {
		return nil, errInput
	}
	pattern := make([]byte, 0, 2*len(caID)+8)
	for start := 0; start < len(caID); {
		end := start
		for {
			end++
			if caID[end-1]&0x80 == 0 {
				break
			}
		}
		pattern = append(pattern, caID[start:end]...)
		pattern = append(pattern, caID[start:end]...)
		start = end
	}
	return pattern, nil
}

func appendBase128(dst []byte, value uint64) []byte {
	var digits [10]byte
	count := 0
	for {
		digits[count] = byte(value & 0x7f)
		count++
		value >>= 7
		if value == 0 {
			break
		}
	}
	for index := count - 1; index >= 0; index-- {
		octet := digits[index]
		if index != 0 {
			octet |= 0x80
		}
		dst = append(dst, octet)
	}
	return dst
}
