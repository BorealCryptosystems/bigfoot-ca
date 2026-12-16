// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package jose

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"

	gojose "github.com/go-jose/go-jose/v4"
)

// SignMTCProofV1 signs route-bound claims with the subject key of an exact
// MTC certificate. The CA must validate that certificate and authorize the
// operation separately. Byte limits apply to the encoded JWS and its header.
func SignMTCProofV1(payload, leafDER []byte, signer crypto.Signer,
	maxTokenBytes, maxHeaderBytes int64,
) (string, error) {
	if len(payload) == 0 || len(leafDER) == 0 || signer == nil ||
		maxTokenBytes <= 0 || maxHeaderBytes <= 0 {
		return "", errors.New("MTC proof signing input is invalid")
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		return "", errors.New("MTC proof certificate is invalid")
	}
	spki, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil || !bytes.Equal(spki, leaf.RawSubjectPublicKeyInfo) {
		return "", errors.New("MTC proof signer does not match certificate key")
	}
	algorithm := guessSignatureAlgorithmFromPublicKey(leaf.PublicKey)
	if algorithm == "" {
		return "", errors.New("MTC proof subject key is unsupported")
	}
	thumbprint := sha256.Sum256(leafDER)
	options := new(gojose.SignerOptions).WithType(SLHProofV1Type).
		WithHeader(gojose.HeaderKey("x5t#S256"),
			base64.RawURLEncoding.EncodeToString(thumbprint[:]))
	jwsSigner, err := NewSigner(gojose.SigningKey{
		Algorithm: gojose.SignatureAlgorithm(algorithm), Key: signer,
	}, options)
	if err != nil {
		return "", errors.New("MTC proof signer is unavailable")
	}
	object, err := jwsSigner.Sign(payload)
	if err != nil {
		return "", errors.New("MTC proof signature failed")
	}
	compact, err := object.CompactSerialize()
	if err != nil || int64(len(compact)) > maxTokenBytes {
		return "", errors.New("MTC proof exceeds token limit")
	}
	verified, err := VerifySLHProofV1(compact, leafDER, leaf.PublicKey,
		maxTokenBytes, maxHeaderBytes)
	if err != nil || !bytes.Equal(verified, payload) {
		return "", errors.New("MTC proof signer produced an invalid JWS")
	}
	return compact, nil
}
