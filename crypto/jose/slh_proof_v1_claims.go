// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package jose

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"time"
)

// SLHProofV1Claims is the signed, route-bound Bigfoot CA proof payload.
// Times are Unix seconds; RequestSHA256 is base64url SHA-256 of the exact
// serialized request field bytes in the received JSON envelope. Parameters
// contains semantic route variables, not a proxy-controlled URL path.
type SLHProofV1Claims struct {
	Version       int               `json:"version"`
	Issuer        string            `json:"iss"`
	Subject       string            `json:"sub"`
	Audience      string            `json:"aud"`
	IssuedAt      int64             `json:"iat"`
	Expiry        int64             `json:"exp"`
	ID            string            `json:"jti"`
	Operation     string            `json:"operation"`
	Method        string            `json:"method"`
	Route         string            `json:"route"`
	Parameters    map[string]string `json:"parameters"`
	RequestSHA256 string            `json:"request_sha256"`
}

// ParseSLHProofV1Claims rejects unknown, duplicate and ill-typed security
// fields after JWS verification. It does not grant any route or identity
// rights, check wall time or reserve replay state; those belong to the CA.
func ParseSLHProofV1Claims(payload []byte) (SLHProofV1Claims, error) {
	var claims SLHProofV1Claims
	fields, err := strictSLHProofObject(payload)
	if err != nil || len(fields) != 12 {
		return claims, errors.New("SLH proof claims are invalid")
	}
	for name, raw := range fields {
		switch name {
		case "version":
			err = json.Unmarshal(raw, &claims.Version)
		case "iss":
			err = json.Unmarshal(raw, &claims.Issuer)
		case "sub":
			err = json.Unmarshal(raw, &claims.Subject)
		case "aud":
			err = json.Unmarshal(raw, &claims.Audience)
		case "iat":
			err = json.Unmarshal(raw, &claims.IssuedAt)
		case "exp":
			err = json.Unmarshal(raw, &claims.Expiry)
		case "jti":
			err = json.Unmarshal(raw, &claims.ID)
		case "operation":
			err = json.Unmarshal(raw, &claims.Operation)
		case "method":
			err = json.Unmarshal(raw, &claims.Method)
		case "route":
			err = json.Unmarshal(raw, &claims.Route)
		case "parameters":
			claims.Parameters, err = strictSLHProofParameters(raw)
		case "request_sha256":
			err = json.Unmarshal(raw, &claims.RequestSHA256)
		default:
			return SLHProofV1Claims{}, errors.New("SLH proof claims contain unsupported field")
		}
		if err != nil || bytes.Equal(raw, []byte("null")) {
			return SLHProofV1Claims{}, errors.New("SLH proof claim is invalid")
		}
	}
	id, idErr := base64.RawURLEncoding.Strict().DecodeString(claims.ID)
	hash, hashErr := base64.RawURLEncoding.Strict().DecodeString(claims.RequestSHA256)
	if claims.Version != 1 || claims.Issuer == "" || claims.Subject == "" ||
		claims.Audience == "" || claims.IssuedAt <= 0 || claims.Expiry <= claims.IssuedAt ||
		claims.Operation == "" || claims.Method == "" || claims.Route == "" ||
		claims.Parameters == nil || idErr != nil || len(id) < 16 || len(id) > 32 ||
		hashErr != nil || len(hash) != sha256.Size {
		return SLHProofV1Claims{}, errors.New("SLH proof claims are invalid")
	}
	return claims, nil
}

// CheckRequest binds a verified proof to the exact JSON request bytes and
// stable route semantics. It does not compare issuer, subject or audience.
func (claims SLHProofV1Claims) CheckRequest(request []byte,
	operation, method, route string, parameters map[string]string,
) error {
	if claims.Operation != operation || claims.Method != method ||
		claims.Route != route ||
		len(claims.Parameters) != len(parameters) {
		return errors.New("SLH proof route does not match")
	}
	for name, value := range parameters {
		actual, ok := claims.Parameters[name]
		if !ok || actual != value {
			return errors.New("SLH proof route parameters do not match")
		}
	}
	want, err := base64.RawURLEncoding.Strict().DecodeString(claims.RequestSHA256)
	if err != nil || len(want) != sha256.Size {
		return errors.New("SLH proof request digest is invalid")
	}
	got := sha256.Sum256(request)
	if subtle.ConstantTimeCompare(want, got[:]) != 1 {
		return errors.New("SLH proof request digest does not match")
	}
	return nil
}

// CheckIdentityAndTime compares signed declarations with identity and audience
// established by the CA after chain validation. maxLifetime and clockSkew
// are policy durations; neither value is inferred from untrusted claims.
func (claims SLHProofV1Claims) CheckIdentityAndTime(
	issuer, subject, audience string, now time.Time,
	maxLifetime, clockSkew time.Duration,
) error {
	if issuer == "" || subject == "" || audience == "" || now.IsZero() ||
		maxLifetime < time.Second || clockSkew < 0 ||
		claims.Issuer != issuer || claims.Subject != subject ||
		claims.Audience != audience || claims.Expiry <= claims.IssuedAt {
		return errors.New("SLH proof identity or time policy is invalid")
	}
	if claims.Expiry-claims.IssuedAt > int64(maxLifetime/time.Second) ||
		time.Unix(claims.IssuedAt, 0).After(now.Add(clockSkew)) ||
		!time.Unix(claims.Expiry, 0).After(now.Add(-clockSkew)) {
		return errors.New("SLH proof is outside its time or audience policy")
	}
	return nil
}

func strictSLHProofParameters(encoded []byte) (map[string]string, error) {
	fields, err := strictSLHProofObject(encoded)
	if err != nil {
		return nil, err
	}
	parameters := make(map[string]string, len(fields))
	for name, raw := range fields {
		if name == "" || bytes.Equal(raw, []byte("null")) {
			return nil, errors.New("SLH proof route parameter is invalid")
		}
		var value string
		if err := json.Unmarshal(raw, &value); err != nil {
			return nil, errors.New("SLH proof route parameter is invalid")
		}
		parameters[name] = value
	}
	return parameters, nil
}

func strictSLHProofObject(encoded []byte) (map[string]json.RawMessage, error) {
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	start, err := decoder.Token()
	if err != nil || start != json.Delim('{') {
		return nil, errors.New("SLH proof object is invalid")
	}
	fields := make(map[string]json.RawMessage)
	for decoder.More() {
		name, err := decoder.Token()
		field, valid := name.(string)
		if err != nil || !valid {
			return nil, errors.New("SLH proof object field is invalid")
		}
		if _, exists := fields[field]; exists {
			return nil, errors.New("SLH proof object has duplicate field")
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, errors.New("SLH proof object value is invalid")
		}
		fields[field] = value
	}
	end, err := decoder.Token()
	if err != nil || end != json.Delim('}') || decoder.Decode(new(any)) != io.EOF {
		return nil, errors.New("SLH proof object is invalid")
	}
	return fields, nil
}
