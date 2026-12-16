// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package jose

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"strings"

	gojose "github.com/go-jose/go-jose/v4"
)

// SLHProofV1Type identifies the Bigfoot CA proof-of-possession profile.
const SLHProofV1Type = "bigfoot-ca-pop+jwt"

// SLHProofV1Header is the strictly parsed protected JWS header. Thumbprint
// is SHA-256 of the exact DER authentication leaf; it does not establish
// trust until the caller resolves and validates that leaf and its chain.
type SLHProofV1Header struct {
	Algorithm  SignatureAlgorithm
	Thumbprint [sha256.Size]byte
}

// SLHProofV1Subject is the base64url SHA-256 identity of the exact leaf DER.
// It is a declaration to compare after certificate and chain validation,
// never an independent source of authorization.
func SLHProofV1Subject(leafDER []byte) (string, error) {
	if len(leafDER) == 0 {
		return "", errors.New("SLH proof certificate is absent")
	}
	digest := sha256.Sum256(leafDER)
	return base64.RawURLEncoding.EncodeToString(digest[:]), nil
}

// ParseSLHProofV1Header validates a compact protected header without granting
// authentication. Both byte limits include their complete encoded inputs.
// Unknown or duplicate header fields, including x5cInsecure, are refused.
func ParseSLHProofV1Header(compact string, maxTokenBytes, maxHeaderBytes int64) (SLHProofV1Header, error) {
	var header SLHProofV1Header
	if maxTokenBytes <= 0 || maxHeaderBytes <= 0 ||
		int64(len(compact)) > maxTokenBytes || strings.Count(compact, ".") != 2 {
		return header, errors.New("SLH proof is not bounded compact JWS")
	}
	first, _, ok := strings.Cut(compact, ".")
	if !ok || first == "" || int64(len(first)) > maxHeaderBytes ||
		strings.ContainsAny(compact, " \t\r\n") {
		return header, errors.New("SLH proof protected header is invalid")
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(first)
	if err != nil || int64(len(decoded)) > maxHeaderBytes {
		return header, errors.New("SLH proof protected header is invalid")
	}
	decoder := json.NewDecoder(bytes.NewReader(decoded))
	start, err := decoder.Token()
	if err != nil || start != json.Delim('{') {
		return header, errors.New("SLH proof protected header is invalid")
	}
	seen := make(map[string]bool, 3)
	var typ, thumbprint string
	for decoder.More() {
		name, err := decoder.Token()
		field, valid := name.(string)
		if err != nil || !valid || seen[field] {
			return SLHProofV1Header{}, errors.New("SLH proof protected header is ambiguous")
		}
		seen[field] = true
		switch field {
		case "alg":
			err = decoder.Decode(&header.Algorithm)
		case "typ":
			err = decoder.Decode(&typ)
		case "x5t#S256":
			err = decoder.Decode(&thumbprint)
		default:
			return SLHProofV1Header{}, errors.New("SLH proof protected header has unsupported field")
		}
		if err != nil {
			return SLHProofV1Header{}, errors.New("SLH proof protected header is invalid")
		}
	}
	end, err := decoder.Token()
	if err != nil || end != json.Delim('}') ||
		decoder.Decode(new(any)) != io.EOF ||
		len(seen) != 3 || typ != SLHProofV1Type || header.Algorithm == "" {
		return SLHProofV1Header{}, errors.New("SLH proof protected header is invalid")
	}
	thumbDER, err := base64.RawURLEncoding.Strict().DecodeString(thumbprint)
	if err != nil || len(thumbDER) != sha256.Size {
		return SLHProofV1Header{}, errors.New("SLH proof thumbprint is invalid")
	}
	copy(header.Thumbprint[:], thumbDER)
	return header, nil
}

// VerifySLHProofV1 verifies the JWS against a separately validated leaf key.
// It returns signed payload bytes for strict operation-specific validation;
// the caller owns the returned slice. It does not authorize an operation,
// validate a chain, consume replay state or decode the request body.
func VerifySLHProofV1(compact string, leafDER []byte, public crypto.PublicKey,
	maxTokenBytes, maxHeaderBytes int64,
) ([]byte, error) {
	header, err := ParseSLHProofV1Header(compact, maxTokenBytes, maxHeaderBytes)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(leafDER)
	if len(leafDER) == 0 || subtle.ConstantTimeCompare(header.Thumbprint[:], digest[:]) != 1 {
		return nil, errors.New("SLH proof certificate thumbprint does not match")
	}
	verifier, err := slhTokenSubjectVerifier(public, header.Algorithm)
	if err != nil {
		return nil, errors.New("SLH proof algorithm does not match certificate key")
	}
	parsed, err := gojose.ParseSigned(compact,
		[]gojose.SignatureAlgorithm{gojose.SignatureAlgorithm(header.Algorithm)})
	if err != nil {
		return nil, errors.New("SLH proof JWS is invalid")
	}
	payload, err := parsed.Verify(verifier)
	if err != nil {
		return nil, errors.New("SLH proof signature is invalid")
	}
	return payload, nil
}
