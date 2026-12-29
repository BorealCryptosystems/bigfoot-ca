// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"io"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/smallstep/nosql/database"
)

const generationMerkleAlgorithm = "RFC9162-SHA256"

// TrustInstancePin identifies a CA instance independently of log numbers,
// cosigners, certificate paths and policy versions. Its canonical bytes and
// digest must be approved out of band; receiving a pin is not approval.
// FormatVersion is 1. CAAlgorithm is ML-DSA-44; MerkleAlgorithm is
// RFC9162-SHA256. Other algorithms are refused, never substituted.
type TrustInstancePin struct {
	FormatVersion   uint8
	AuthorityID     string
	CAID            []byte
	CAAlgorithm     string
	CAPublic        []byte
	MerkleAlgorithm string
}

func (pin TrustInstancePin) validate() error {
	if pin.FormatVersion != 1 || len(pin.AuthorityID) == 0 || len(pin.AuthorityID) > 255 ||
		pin.CAAlgorithm != "ML-DSA-44" || pin.MerkleAlgorithm != generationMerkleAlgorithm {
		return ErrState
	}
	for _, b := range []byte(pin.AuthorityID) {
		if b < '!' || b > '~' {
			return ErrState
		}
	}
	if _, err := certificate.Name(pin.CAID); err != nil {
		return ErrState
	}
	if _, err := mldsa.NewPublicKey(mldsa.MLDSA44(), pin.CAPublic); err != nil {
		return ErrState
	}
	return nil
}

// Identity returns the stable digest used by generation domains. It validates
// the pin's parameters but does not establish the pin's provenance or trust.
func (pin TrustInstancePin) Identity() ([32]byte, error) {
	if err := pin.validate(); err != nil {
		return [32]byte{}, err
	}
	data, err := json.Marshal(pin)
	if err != nil {
		return [32]byte{}, ErrState
	}
	material := append([]byte("Bigfoot MTC trust instance v1\x00"), data...)
	return sha256.Sum256(material), nil
}

// EncodeTrustInstancePin returns owned canonical bytes for independent
// approval. It performs no storage or network operation.
func EncodeTrustInstancePin(pin TrustInstancePin) ([]byte, error) {
	if err := pin.validate(); err != nil {
		return nil, err
	}
	return json.Marshal(pin)
}

// DecodeTrustInstancePin rejects unknown fields, duplicate keys and alternate
// encodings. maxBytes is a caller-supplied positive bound, at most 4 MiB.
// A successful parse is not an authorization to bootstrap an existing CA.
func DecodeTrustInstancePin(data []byte, maxBytes int) (TrustInstancePin, error) {
	var pin TrustInstancePin
	if err := decodeCanonicalGenerationJSON(data, maxBytes, &pin); err != nil {
		return TrustInstancePin{}, err
	}
	if err := pin.validate(); err != nil {
		return TrustInstancePin{}, err
	}
	return pin, nil
}

func decodeCanonicalGenerationJSON(data []byte, maxBytes int, target any) error {
	return decodeCanonicalGenerationJSONBounded(data, maxBytes, database.MaxBoundedGetValueBytes, target)
}

// The HTTPS wrapper allows base64 expansion of a bounded policy. Stored
// documents and evidence retain their smaller four-MiB ceiling.
func decodeCanonicalGenerationJSONBounded(data []byte, maxBytes, ceiling int, target any) error {
	if maxBytes <= 0 || maxBytes > ceiling || len(data) == 0 || len(data) > maxBytes {
		return ErrLimit
	}
	// JSON policy objects need at most eight nesting levels. Scan before
	// decoding, so malformed or excessive nesting cannot allocate structures.
	depth := 0
	quoted := false
	escaped := false
	for _, b := range data {
		if quoted {
			if escaped {
				escaped = false
			} else if b == '\\' {
				escaped = true
			} else if b == '"' {
				quoted = false
			}
			continue
		}
		switch b {
		case '"':
			quoted = true
		case '{', '[':
			depth++
			if depth > 8 {
				return ErrState
			}
		case '}', ']':
			depth--
			if depth < 0 {
				return ErrState
			}
		}
	}
	if quoted || depth != 0 {
		return ErrState
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(target) != nil || decoder.Decode(new(any)) != io.EOF {
		return ErrState
	}
	canonical, err := json.Marshal(target)
	if err != nil || !bytes.Equal(data, canonical) {
		return ErrState
	}
	return nil
}
