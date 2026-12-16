// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package jose

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
	gojose "github.com/go-jose/go-jose/v4"
)

const privateSLHAlgorithmPrefix = "https://github.com/BorealCryptosystems/bigfoot-ca/jose/alg/"

// DefaultSLHX5cTokenLimitBytes bounds inspection of inherited X5C tokens.
// The legacy SLH token is rejected before authorization; proof-v1 tokens use
// their separate policy limits.
const DefaultSLHX5cTokenLimitBytes int64 = 192 << 20

// SelectSLHX5cToken detects an inherited compact JWS whose protected
// algorithm or X5C chain indicates SLH-DSA. Callers reject this legacy format
// before authorization. This bounded inspection grants no trust;
// maxHeaderBytes limits the protected header's encoded bytes. Malformed
// classical tokens remain with their existing parser and must be refused there.
func SelectSLHX5cToken(token string, maxHeaderBytes int64) bool {
	if maxHeaderBytes <= 0 {
		return false
	}
	separator := strings.IndexByte(token, '.')
	if separator <= 0 || int64(separator) > maxHeaderBytes {
		return false
	}
	protected, err := base64.RawURLEncoding.Strict().DecodeString(token[:separator])
	if err != nil || int64(len(protected)) > maxHeaderBytes {
		return false
	}
	var header struct {
		Algorithm string   `json:"alg"`
		Chain     []string `json:"x5cInsecure"`
	}
	if json.Unmarshal(protected, &header) != nil {
		return false
	}
	for _, profile := range slhdsa.Profiles() {
		algorithm, err := SLHSignatureAlgorithm(profile)
		if err == nil && header.Algorithm == string(algorithm) {
			return true
		}
	}
	for _, encoded := range header.Chain {
		if int64(base64.StdEncoding.DecodedLen(len(encoded))) > maxHeaderBytes {
			return false
		}
		certificate, err := base64.StdEncoding.Strict().DecodeString(encoded)
		if err != nil {
			return false
		}
		if hasExactSLHCertificateOID(certificate) {
			return true
		}
	}
	return false
}

func hasExactSLHCertificateOID(der []byte) bool {
	var envelope struct {
		TBS       asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}
	if rest, err := asn1.Unmarshal(der, &envelope); err != nil || len(rest) != 0 {
		return false
	}
	if _, err := slhdsa.ProfileByOID(envelope.Algorithm.Algorithm); err == nil {
		return true
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		return false
	}
	var subject struct {
		Algorithm pkix.AlgorithmIdentifier
		Key       asn1.BitString
	}
	if rest, err := asn1.Unmarshal(certificate.RawSubjectPublicKeyInfo,
		&subject); err != nil || len(rest) != 0 {
		return false
	}
	_, err = slhdsa.ProfileByOID(subject.Algorithm.Algorithm)
	return err == nil
}

// SLHSignatureAlgorithm returns the exact JWS alg selected for an RFC 9909
// subject key. Only SHA2-128s and SHAKE-128s Pure use the names in the
// November 2026 Internet-Draft; the other names are private to bigfoot-ca.
// These identifiers never trigger a network request and are not added to
// the general JOSE signer allowlist.
func SLHSignatureAlgorithm(profile slhdsa.Profile) (SignatureAlgorithm, error) {
	if _, err := profile.OID(); err != nil {
		return "", errors.New("unsupported SLH JOSE profile")
	}
	switch profile.String() {
	case "SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128s":
		return SignatureAlgorithm(profile.String()), nil
	default:
		return SignatureAlgorithm(privateSLHAlgorithmPrefix + profile.String()), nil
	}
}

type slhTokenVerifier struct {
	key     *slhdsa.PublicKey
	profile slhdsa.Profile
	alg     SignatureAlgorithm
}

func (v slhTokenVerifier) Public() *gojose.JSONWebKey { return nil }

func (v slhTokenVerifier) Algs() []gojose.SignatureAlgorithm {
	return []gojose.SignatureAlgorithm{v.alg}
}

func (v slhTokenVerifier) VerifyPayload(payload, signature []byte,
	alg gojose.SignatureAlgorithm,
) error {
	if alg != v.alg {
		return errors.New("SLH proof algorithm does not match the subject key")
	}
	return slhdsa.Verify(v.key, v.profile, payload, signature)
}

func slhTokenSubjectVerifier(key any, algorithm SignatureAlgorithm) (any, error) {
	switch public := key.(type) {
	case *slhdsa.PublicKey:
		expected, err := SLHSignatureAlgorithm(public.Profile())
		if err == nil && algorithm == expected {
			return slhTokenVerifier{key: public, profile: public.Profile(), alg: expected}, nil
		}
	case ed25519.PublicKey:
		if algorithm == EdDSA {
			return public, nil
		}
	case *ecdsa.PublicKey:
		switch public.Curve.Params().Name {
		case P256:
			if algorithm == ES256 {
				return public, nil
			}
		case P384:
			if algorithm == ES384 {
				return public, nil
			}
		case P521:
			if algorithm == ES512 {
				return public, nil
			}
		}
	case *rsa.PublicKey:
		switch algorithm {
		case RS256, RS384, RS512, PS256, PS384, PS512:
			return public, nil
		}
	case *mldsa.PublicKey:
		if algorithm == SignatureAlgorithm(getMLDSAAlgorithm(public)) {
			return public, nil
		}
	}
	return nil, errors.New("unsupported subject key or JOSE algorithm")
}
