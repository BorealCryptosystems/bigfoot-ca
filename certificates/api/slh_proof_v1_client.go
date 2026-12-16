// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
)

// SLHProofV1ClientInput describes one request to a route that uses the
// versioned proof protocol. AuthenticationLeafDER is the local certified
// subject used to sign and compute x5t#S256. PresentedDER is optional; when
// used for a first presentation it contains the same leaf first, followed by
// intermediates but not a trust anchor. Request is a JSON
// object; its final serialized bytes are signed. Issuer is the stable ID of
// the provisioner authorizing this operation, not its display name.
// AuthorityID is the stable logical CA ID. Both come from explicit client
// configuration and are checked again by the server after authorization.
// The caller owns every input and the returned body. All limits are bytes.
type SLHProofV1ClientInput struct {
	AuthenticationLeafDER []byte
	PresentedDER          [][]byte
	Signer                crypto.Signer
	Issuer                string
	AuthorityID           string
	Operation             string
	Method                string
	Route                 string
	Parameters            map[string]string
	Request               json.RawMessage
	Policy                config.SLHProofPolicy
	DERLimits             composite.DERLimits
	Now                   time.Time
}

type slhProofV1ClientEnvelope struct {
	Version       int             `json:"version"`
	Proof         string          `json:"proof"`
	Certificate   string          `json:"certificate,omitempty"`
	Intermediates []string        `json:"intermediates"`
	Request       json.RawMessage `json:"request"`
}

// BuildSLHProofV1Envelope returns one bounded JSON body for the dedicated
// SLHProofV1MediaType. It signs with the certified subject key, which can be
// SLH or a qualified classical key under an SLH issuer. A valid envelope is
// only an authentication attempt; the server still validates the path,
// current provisioner rights, route claims and replay state. No token or
// private key is included in returned errors.
func BuildSLHProofV1Envelope(input SLHProofV1ClientInput) ([]byte, error) {
	policy := input.Policy
	if len(input.AuthenticationLeafDER) == 0 ||
		int64(len(input.AuthenticationLeafDER)) > policy.CertificateDERBytes ||
		len(input.PresentedDER) > policy.MaxCertificates ||
		input.Signer == nil || input.Issuer == "" ||
		input.AuthorityID == "" || input.Operation == "" ||
		input.Method == "" || input.Route == "" ||
		input.Parameters == nil || policy.JWSBytes <= 0 ||
		policy.CertificateDERBytes <= 0 || policy.ChainDERBytes <= 0 ||
		policy.BodyBytes <= 0 || policy.HeaderBytes <= 0 ||
		policy.Lifetime < time.Second || input.DERLimits.MaxBytes <= 0 ||
		input.Now.IsZero() || input.Issuer != strings.TrimSpace(input.Issuer) ||
		input.AuthorityID != strings.TrimSpace(input.AuthorityID) {
		return nil, errors.New("SLH proof client configuration is invalid")
	}
	if len(input.PresentedDER) > 0 &&
		!bytes.Equal(input.PresentedDER[0], input.AuthenticationLeafDER) {
		return nil, errors.New("SLH proof presented leaf does not match signer leaf")
	}
	request, err := json.Marshal(input.Request)
	if err != nil || len(request) == 0 || request[0] != '{' {
		return nil, errors.New("SLH proof request is invalid")
	}
	if int64(len(request)) > policy.BodyBytes ||
		rejectSLHProofV1JSONDuplicates(request) != nil {
		return nil, errors.New("SLH proof request exceeds its limit or is ambiguous")
	}
	encodedChain := make([]string, len(input.PresentedDER))
	var chainBytes, encodedBytes int64
	for index, der := range input.PresentedDER {
		if len(der) == 0 || int64(len(der)) > policy.CertificateDERBytes ||
			int64(len(der)) > policy.ChainDERBytes-chainBytes {
			return nil, errors.New("SLH proof presented chain exceeds its limit")
		}
		chainBytes += int64(len(der))
		encodedChain[index] = base64.StdEncoding.EncodeToString(der)
		encodedBytes += int64(len(encodedChain[index]))
		if encodedBytes > policy.BodyBytes-int64(len(request)) {
			return nil, errors.New("SLH proof body exceeds its limit")
		}
	}
	identifier := make([]byte, 16)
	if _, err := rand.Read(identifier); err != nil {
		return nil, errors.New("SLH proof identifier is unavailable")
	}
	issuedAt := input.Now.UTC().Unix()
	lifetimeSeconds := int64(policy.Lifetime / time.Second)
	if lifetimeSeconds <= 0 || issuedAt <= 0 ||
		issuedAt > int64(^uint64(0)>>1)-lifetimeSeconds {
		return nil, errors.New("SLH proof lifetime is invalid")
	}
	subject, err := jose.SLHProofV1Subject(input.AuthenticationLeafDER)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(request)
	claims := jose.SLHProofV1Claims{
		Version: 1, Issuer: input.Issuer, Subject: subject,
		Audience: input.AuthorityID, IssuedAt: issuedAt,
		Expiry:    issuedAt + lifetimeSeconds,
		ID:        base64.RawURLEncoding.EncodeToString(identifier),
		Operation: input.Operation, Method: input.Method,
		Route: input.Route, Parameters: input.Parameters,
		RequestSHA256: base64.RawURLEncoding.EncodeToString(digest[:]),
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return nil, errors.New("SLH proof claims cannot be encoded")
	}
	proof, err := jose.SignSLHProofV1(payload, input.AuthenticationLeafDER,
		input.Signer, input.DERLimits, policy.JWSBytes, policy.HeaderBytes)
	if err != nil {
		return nil, err
	}
	envelope := slhProofV1ClientEnvelope{
		Version: 1, Proof: proof, Intermediates: []string{}, Request: request,
	}
	if len(encodedChain) > 0 {
		envelope.Certificate = encodedChain[0]
		envelope.Intermediates = encodedChain[1:]
	}
	body, err := json.Marshal(envelope)
	if err != nil || int64(len(body)) > policy.BodyBytes {
		return nil, errors.New("SLH proof body exceeds its limit")
	}
	return body, nil
}
