// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"crypto"
	"crypto/x509/pkix"
	"encoding/asn1"
)

// RFC 4055 parameters bind the message hash, MGF1 hash and salt length.
func slhRSAPSSParameters(hash crypto.Hash) (asn1.RawValue, error) {
	var suffix int
	var saltLength int
	switch hash {
	case crypto.SHA256:
		suffix, saltLength = 1, 32
	case crypto.SHA384:
		suffix, saltLength = 2, 48
	case crypto.SHA512:
		suffix, saltLength = 3, 64
	default:
		return asn1.RawValue{}, ErrSLHIssuance
	}
	hashAlgorithm := pkix.AlgorithmIdentifier{
		Algorithm:  asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, suffix},
		Parameters: asn1.NullRawValue,
	}
	hashDER, err := asn1.Marshal(hashAlgorithm)
	if err != nil {
		return asn1.RawValue{}, err
	}
	parameters, err := asn1.Marshal(struct {
		Hash       pkix.AlgorithmIdentifier `asn1:"explicit,tag:0"`
		MGF        pkix.AlgorithmIdentifier `asn1:"explicit,tag:1"`
		SaltLength int                      `asn1:"explicit,tag:2"`
	}{
		Hash: hashAlgorithm,
		MGF: pkix.AlgorithmIdentifier{
			Algorithm:  asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 8},
			Parameters: asn1.RawValue{FullBytes: hashDER},
		},
		SaltLength: saltLength,
	})
	if err != nil {
		return asn1.RawValue{}, err
	}
	return asn1.RawValue{FullBytes: parameters}, nil
}
