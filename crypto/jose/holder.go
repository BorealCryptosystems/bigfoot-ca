// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package jose

import (
	"crypto/x509"
	"encoding/base64"
	"errors"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/go-jose/go-jose/v4/jwt"
)

// VerifyHolderX5C authenticates one bounded compact renewal JWS against
// the subject in its protected x5cInsecure header. The returned DER is
// untrusted until the caller verifies its exact local receipt, chain,
// revocation, claims and authorization. SLH subjects require proof v1.
func VerifyHolderX5C(token string, pair bool, limits composite.DERLimits, maxChain int, maxBytes int64, claims any) ([][]byte, error) {
	invalid := errors.New("invalid holder proof")
	if token == "" || int64(len(token)) > maxBytes || claims == nil || maxChain < 1 || limits.MaxBytes <= 0 || strings.ContainsAny(token, " \t\r\n") {
		return nil, invalid
	}
	algorithms := supportedSignatureAlgorithms
	if pair {
		algorithms = nil
		for _, profile := range composite.Profiles() {
			if !profile.Available() {
				continue
			}
			alg, err := CompositeSignatureAlgorithm(profile)
			if err != nil {
				return nil, invalid
			}
			algorithms = append(algorithms, alg)
		}
	}
	parsed, err := jwt.ParseSigned(token, algorithms)
	if err != nil || len(parsed.Headers) != 1 {
		return nil, invalid
	}
	header, ok := parsed.Headers[0].ExtraHeaders[HeaderKey(X5cInsecureKey)].([]any)
	if !ok || len(header) == 0 || len(header) > maxChain {
		return nil, invalid
	}
	chain := make([][]byte, len(header))
	for i, item := range header {
		s, ok := item.(string)
		if !ok || len(s) > base64.StdEncoding.EncodedLen(limits.MaxBytes) {
			return nil, invalid
		}
		b, err := base64.StdEncoding.Strict().DecodeString(s)
		if err != nil || len(b) == 0 || len(b) > limits.MaxBytes || base64.StdEncoding.EncodeToString(b) != s {
			return nil, invalid
		}
		chain[i] = b
	}
	if composite.CheckTransportChain(chain) != nil {
		return nil, invalid
	}
	leaf, err := composite.ParseMixedCertificate(chain[0], limits)
	if err != nil || leaf.IsCA || leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return nil, invalid
	}
	alg := SignatureAlgorithm(parsed.Headers[0].Algorithm)
	var verifier any
	if pair {
		key, ok := leaf.PublicKey.(*composite.PublicKey)
		if !ok {
			return nil, invalid
		}
		want, err := CompositeSignatureAlgorithm(key.Profile())
		if err != nil || alg != want {
			return nil, invalid
		}
		verifier = compositeTokenVerifier{key: key, alg: alg}
	} else {
		verifier, err = slhTokenSubjectVerifier(leaf.PublicKey, alg)
		if err != nil {
			return nil, invalid
		}
	}
	if parsed.Claims(verifier, claims) != nil {
		return nil, invalid
	}
	return chain, nil
}
