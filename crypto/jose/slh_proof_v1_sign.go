// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package jose

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
	gojose "github.com/go-jose/go-jose/v4"
)

type slhProofV1OpaqueSigner struct {
	key     crypto.Signer
	profile slhdsa.Profile
	alg     SignatureAlgorithm
}

func (signer slhProofV1OpaqueSigner) Public() *gojose.JSONWebKey { return nil }

func (signer slhProofV1OpaqueSigner) Algs() []gojose.SignatureAlgorithm {
	return []gojose.SignatureAlgorithm{gojose.SignatureAlgorithm(signer.alg)}
}

func (signer slhProofV1OpaqueSigner) SignPayload(payload []byte,
	algorithm gojose.SignatureAlgorithm,
) ([]byte, error) {
	if algorithm != gojose.SignatureAlgorithm(signer.alg) {
		return nil, errors.New("SLH proof signer algorithm does not match")
	}
	return signer.key.Sign(rand.Reader, payload,
		slhdsa.SigningOptions{Profile: signer.profile})
}

// SignSLHProofV1 signs exact payload bytes with a local or capable KMS signer
// whose public key equals the validated leaf SPKI. The leaf may have an SLH
// or classical subject key when its issuer signature is SLH. The caller owns the
// returned compact JWS and must supply route-bound claims as payload. This
// helper does not validate the certificate chain or authorize an operation.
// Byte limits include the encoded compact JWS and protected header.
func SignSLHProofV1(payload, leafDER []byte, signer crypto.Signer,
	derLimits composite.DERLimits, maxTokenBytes, maxHeaderBytes int64,
) (string, error) {
	if len(payload) == 0 || len(leafDER) == 0 || signer == nil ||
		maxTokenBytes <= 0 || maxHeaderBytes <= 0 {
		return "", errors.New("SLH proof signing input is invalid")
	}
	leaf, err := composite.ParseSLHCertificate(leafDER, derLimits)
	if err != nil {
		return "", errors.New("SLH proof leaf is invalid")
	}
	public, err := leaf.SubjectPublicKey()
	if err != nil {
		return "", errors.New("SLH proof leaf key is invalid")
	}
	var signerSPKI []byte
	if slhPublic, ok := signer.Public().(*slhdsa.PublicKey); ok {
		signerSPKI, err = slhdsa.MarshalSPKI(slhPublic)
	} else {
		signerSPKI, err = x509.MarshalPKIXPublicKey(signer.Public())
	}
	if err != nil || !bytes.Equal(signerSPKI, leaf.SubjectPublicKeyInfoDER()) {
		return "", errors.New("SLH proof signer does not match certificate key")
	}
	algorithm := guessSignatureAlgorithmFromPublicKey(public)
	var signingKey any = signer
	if slhPublic, ok := public.(*slhdsa.PublicKey); ok {
		algorithm, err = SLHSignatureAlgorithm(slhPublic.Profile())
		signingKey = slhProofV1OpaqueSigner{
			key: signer, profile: slhPublic.Profile(), alg: algorithm,
		}
	}
	if err != nil || algorithm == "" {
		return "", errors.New("SLH proof profile is unsupported")
	}
	thumbprint := sha256.Sum256(leafDER)
	options := new(gojose.SignerOptions).WithType(SLHProofV1Type).WithHeader(
		gojose.HeaderKey("x5t#S256"),
		base64.RawURLEncoding.EncodeToString(thumbprint[:]),
	)
	jwsSigner, err := NewSigner(gojose.SigningKey{
		Algorithm: gojose.SignatureAlgorithm(algorithm),
		Key:       signingKey,
	}, options)
	if err != nil {
		return "", errors.New("SLH proof signer is unavailable")
	}
	object, err := jwsSigner.Sign(payload)
	if err != nil {
		return "", errors.New("SLH proof signature failed")
	}
	compact, err := object.CompactSerialize()
	if err != nil || int64(len(compact)) > maxTokenBytes {
		return "", errors.New("SLH proof exceeds its token limit")
	}
	verified, err := VerifySLHProofV1(compact, leafDER, public,
		maxTokenBytes, maxHeaderBytes)
	if err != nil || !bytes.Equal(verified, payload) {
		return "", errors.New("SLH proof signer produced an invalid JWS")
	}
	return compact, nil
}
