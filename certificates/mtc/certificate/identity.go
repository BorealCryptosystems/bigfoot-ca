// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package certificate encodes and validates standalone MTC certificates. It
// has no dependency on the issuance log or the CA authorization state.
package certificate

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math"
	"strconv"
	"strings"
)

var ErrCertificate = errors.New("mtc: invalid standalone certificate")
var ErrLimit = errors.New("mtc: certificate resource limit")
var ErrToolchainUnavailable = errors.New("mtc: standalone certificates require Go 1.27 or newer")

// StandaloneAvailable reports whether this build can validate standalone
// MTC certificates. A client that cannot validate must not start issuance.
func StandaloneAvailable() bool { return standaloneAvailable }

var proofOID = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 67}
var trustAnchorAttributeOID = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 25, 3}

// HasMTCProofAlgorithm identifies the MTC proof OID in the outer certificate
// signatureAlgorithm. It is a routing check, not proof validation. Callers
// must use VerifyStandalone or VerifyLandmarkRelative before trusting DER.
func HasMTCProofAlgorithm(der []byte) bool {
	fields, err := rawFields(der)
	if err != nil || len(fields) != 3 {
		return false
	}
	var algorithm pkix.AlgorithmIdentifier
	rest, err := asn1.Unmarshal(fields[1], &algorithm)
	return err == nil && len(rest) == 0 && algorithm.Algorithm.Equal(proofOID)
}

// Limits bounds input and each variable-length collection before expensive
// copies or signature verification. MaxExtensionBytes counts encoded proof
// extension records, including their four-byte type and length headers. All
// values must be strictly positive.
type Limits struct {
	MaxCSRBytes         int
	MaxCertificateBytes int
	MaxProofBytes       int
	MaxCosignatures     int
	MaxExtensions       int
	MaxExtensionBytes   int
	MaxASN1Depth        int
	MaxASN1Elements     int
}

// DefaultLimits is the initial standalone profile. The certificate and CSR
// bounds follow the effective Go TLS Certificate message limit chosen for
// Bigfoot CA. The proof budget covers two ML-DSA-44 signatures, a Merkle path
// at the maximum 2^48 log size, and the configured extension budget. These
// are policy defaults, not limits imposed by the MTC format; callers may
// supply a different, explicitly qualified Limits value.
func DefaultLimits() Limits {
	return Limits{
		MaxCSRBytes:         256 << 10,
		MaxCertificateBytes: 256 << 10,
		MaxProofBytes:       16 << 10,
		MaxCosignatures:     2,
		MaxExtensions:       8,
		MaxExtensionBytes:   4 << 10,
		MaxASN1Depth:        32,
		MaxASN1Elements:     10000,
	}
}

func (limits Limits) valid() bool {
	return limits.MaxCSRBytes > 0 && limits.MaxCertificateBytes > 0 && limits.MaxProofBytes > 0 &&
		limits.MaxCosignatures > 0 && limits.MaxExtensions > 0 &&
		limits.MaxExtensionBytes > 0 &&
		limits.MaxASN1Depth > 0 && limits.MaxASN1Elements > 0 &&
		limits.MaxProofBytes <= limits.MaxCertificateBytes
}

// Name returns the C2SP cosigner name for one binary TrustAnchorID. The ID
// contains the contents octets of a DER RELATIVE-OID, at most 32 bytes.
func Name(id []byte) (string, error) {
	if len(id) == 0 || len(id) > 32 {
		return "", ErrCertificate
	}
	var arcs []string
	for offset := 0; offset < len(id); {
		var value uint64
		first := true
		for {
			if offset >= len(id) {
				return "", ErrCertificate
			}
			octet := id[offset]
			offset++
			if first && octet == 0x80 ||
				value > (math.MaxUint64-uint64(octet&0x7f))>>7 {
				return "", ErrCertificate
			}
			first = false
			value = value<<7 | uint64(octet&0x7f)
			if octet&0x80 == 0 {
				break
			}
		}
		arcs = append(arcs, strconv.FormatUint(value, 10))
	}
	if len(arcs) == 0 || arcs[0] == "0" {
		return "", ErrCertificate
	}
	return "oid/1.3.6.1.4.1." + strings.Join(arcs, "."), nil
}

// LandmarkTrustAnchorID identifies one exact landmark-relative trust path.
// MTC-09 section 8.2 encodes it as caID.1.logNumber.landmarkNumber.
func LandmarkTrustAnchorID(caID []byte, logNumber uint16,
	landmarkNumber uint64,
) ([]byte, error) {
	if _, err := Name(caID); err != nil || logNumber == 0 || landmarkNumber == 0 {
		return nil, ErrCertificate
	}
	id := append(append([]byte(nil), caID...), 1)
	id = appendRelativeOIDArc(id, uint64(logNumber))
	id = appendRelativeOIDArc(id, landmarkNumber)
	if _, err := Name(id); err != nil {
		return nil, ErrCertificate
	}
	return id, nil
}

// LandmarkGroupID identifies the MTC-09 single-log group whose latest
// authenticated landmark is landmarkNumber. It contains the CA ID and all
// relative IDs from this log with landmark number up to landmarkNumber.
func LandmarkGroupID(caID []byte, logNumber uint16,
	landmarkNumber uint64,
) ([]byte, error) {
	if _, err := Name(caID); err != nil || logNumber == 0 || landmarkNumber == 0 {
		return nil, ErrCertificate
	}
	id := append(append([]byte(nil), caID...), 2)
	id = appendRelativeOIDArc(id, uint64(logNumber))
	id = appendRelativeOIDArc(id, landmarkNumber)
	if _, err := Name(id); err != nil {
		return nil, ErrCertificate
	}
	return id, nil
}

func appendRelativeOIDArc(dst []byte, value uint64) []byte {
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

// IssuerName is the exact distinguished name for an MTC CA TrustAnchorID.
func IssuerName(caID []byte) ([]byte, error) {
	if _, err := Name(caID); err != nil {
		return nil, err
	}
	attribute := pkix.AttributeTypeAndValue{
		Type: trustAnchorAttributeOID,
		Value: asn1.RawValue{
			Tag: 13, Bytes: append([]byte(nil), caID...),
		},
	}
	value, err := asn1.Marshal(pkix.RDNSequence{{attribute}})
	if err != nil {
		return nil, ErrCertificate
	}
	return value, nil
}

// LogOrigin derives the single-log C2SP origin from the CA ID and log number.
func LogOrigin(caID []byte, logNumber uint16) (string, error) {
	if logNumber == 0 {
		return "", ErrCertificate
	}
	name, err := Name(caID)
	if err != nil {
		return "", err
	}
	return name + ".0." + strconv.FormatUint(uint64(logNumber), 10), nil
}
