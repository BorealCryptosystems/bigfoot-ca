// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmeAPI "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/api"
)

const (
	maxGenericACMEJSONBytes  = 1 << 20
	maxGenericACMEJSONDepth  = 64
	maxGenericACMEJSONTokens = 65536
)

type acmeJSONObjectSchema uint8

const (
	acmeUnknownObject acmeJSONObjectSchema = iota
	acmeDirectoryObject
	acmeDirectoryMetaObject
	acmeLifecycleObject
	acmeAccountObject
	acmeOrdersObject
	acmeProblemObject
	acmeOrderObject
	acmeAuthorizationObject
	acmeChallengeObject
	acmeIdentifierObject
	acmeBooleanValue
)

func acmeJSONFieldSchema(schema acmeJSONObjectSchema, key string) (acmeJSONObjectSchema, error) {
	var fields []string
	switch schema {
	case acmeDirectoryObject:
		fields = []string{"newNonce", "newAccount", "newOrder", "newAuthz", "revokeCert", "keyChange", "renewalInfo", "meta"}
	case acmeDirectoryMetaObject:
		fields = []string{"termsOfService", "website", "caaIdentities", "externalAccountRequired", "bigfootMtcLifecycle", "popSupported"}
	case acmeLifecycleObject:
		fields = []string{"version", "operations"}
	case acmeAccountObject:
		fields = []string{"contact", "status", "orders", "externalAccountBinding"}
	case acmeOrdersObject:
		fields = []string{"orders"}
	case acmeProblemObject:
		fields = []string{"type", "detail", "instance", "identifier", "subproblems"}
	case acmeOrderObject:
		fields = []string{"id", "status", "expires", "identifiers", "notBefore", "notAfter", "error", "authorizations", "finalize", "certificate", "replaces", "popKey"}
	case acmeAuthorizationObject:
		fields = []string{"identifier", "status", "challenges", "wildcard", "expires", "error"}
	case acmeChallengeObject:
		fields = []string{"type", "status", "token", "validated", "url", "target", "error", "key", "challenge_ciphertext"}
	case acmeIdentifierObject:
		fields = []string{"type", "value"}
	}
	for _, field := range fields {
		if strings.EqualFold(key, field) {
			if key != field {
				return acmeUnknownObject, errors.New("ACME JSON response contains a noncanonical protocol field")
			}
			switch {
			case schema == acmeProblemObject && key == "identifier":
				return acmeIdentifierObject, nil
			case schema == acmeProblemObject && key == "subproblems":
				return acmeProblemObject, nil
			case schema == acmeDirectoryObject && key == "meta":
				return acmeDirectoryMetaObject, nil
			case schema == acmeDirectoryMetaObject && key == "popSupported":
				return acmeBooleanValue, nil
			case schema == acmeDirectoryMetaObject && key == "bigfootMtcLifecycle":
				return acmeLifecycleObject, nil
			case schema == acmeOrderObject && key == "identifiers":
				return acmeIdentifierObject, nil
			case schema == acmeOrderObject && key == "error":
				return acmeProblemObject, nil
			case schema == acmeAuthorizationObject && key == "identifier":
				return acmeIdentifierObject, nil
			case schema == acmeAuthorizationObject && key == "challenges":
				return acmeChallengeObject, nil
			case schema == acmeAuthorizationObject && key == "wildcard":
				return acmeBooleanValue, nil
			case schema == acmeAuthorizationObject && key == "error":
				return acmeProblemObject, nil
			case schema == acmeChallengeObject && key == "error":
				return acmeProblemObject, nil
			}
			return acmeUnknownObject, nil
		}
	}
	return acmeUnknownObject, nil
}

// readStrictACMEJSON rejects ambiguous object members before decoding an
// untrusted ACME directory or account object. The caller owns the response;
// this function closes its body on every path.
func readStrictACMEJSON(response *http.Response, target any) error {
	return readStrictACMEJSONWithMediaType(response, target, "application/json",
		maxGenericACMEJSONBytes)
}

// readACMESuccessJSON preserves the inherited client behavior for existing
// consumers, while enforcing RFC response framing on explicitly strict
// generic clients before the response can influence another signed request.
func (c *ACMEClient) readACMESuccessJSON(response *http.Response,
	wantStatus int, target any,
) error {
	if c != nil && c.strictResources {
		if response == nil || response.StatusCode != wantStatus {
			return errors.New("unexpected ACME response status " +
				strconv.Itoa(responseStatus(response)))
		}
		return readStrictACMEJSON(response, target)
	}
	if response == nil || response.Body == nil {
		return errors.New("ACME response has no body")
	}
	return readJSON(response.Body, target)
}

func responseStatus(response *http.Response) int {
	if response == nil {
		return 0
	}
	return response.StatusCode
}

func validACMECertificateResponse(response *http.Response) bool {
	if response == nil || response.StatusCode != http.StatusOK ||
		len(response.Header.Values("Content-Type")) != 1 ||
		response.Header.Get("Content-Encoding") != "" {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	return err == nil && mediaType == "application/pem-certificate-chain"
}

// A 200 challenge response describes the current state; an invalid challenge
// is still a valid protocol object. Callers decide the resulting workflow.
func validACMEChallengeResponse(challenge *acme.Challenge) bool {
	if challenge == nil || challenge.Type == "" || challenge.URL == "" {
		return false
	}
	switch challenge.Status {
	case acme.StatusPending, acme.StatusProcessing,
		acme.StatusValid, acme.StatusInvalid:
		return true
	default:
		return false
	}
}

// RFC 8555 permits all five order states in the updated order returned by a
// successful finalize POST. This validates the object, not certificate issue.
func validACMEFinalizedOrderResponse(order *acme.Order) bool {
	if order == nil {
		return false
	}
	switch order.Status {
	case acme.StatusPending, acme.StatusReady, acme.StatusProcessing,
		acme.StatusValid, acme.StatusInvalid:
		return true
	default:
		return false
	}
}

func validACMENewOrderResponse(order *acme.Order) bool {
	return order != nil && len(order.Identifiers) != 0 &&
		order.FinalizeURL != "" &&
		(order.Status == acme.StatusPending || order.Status == acme.StatusReady)
}

func validACMEOrderSnapshot(order *acme.Order) bool {
	return order != nil && len(order.Identifiers) != 0 &&
		order.FinalizeURL != "" && validACMEFinalizedOrderResponse(order)
}

func validACMEAuthorizationResponse(authorization *acme.Authorization) bool {
	if authorization == nil || authorization.Identifier.Type == "" ||
		(authorization.Identifier.Value == "") != (authorization.Identifier.Type == acme.PoP) {
		return false
	}
	switch authorization.Status {
	case acme.StatusPending, acme.StatusValid, acme.StatusInvalid,
		acme.StatusDeactivated, acme.StatusRevoked, acme.Status("expired"):
		return true
	default:
		return false
	}
}

func readStrictACMEJSONWithMediaType(response *http.Response, target any,
	wantMediaType string, maxBytes int64,
) error {
	if response == nil || response.Body == nil {
		return errors.New("ACME response has no body")
	}
	defer response.Body.Close()
	if len(response.Header.Values("Content-Type")) != 1 {
		return errors.New("ACME response has an ambiguous content type")
	}
	mediaType, params, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || !strings.EqualFold(mediaType, wantMediaType) {
		return errors.New("ACME response has an invalid content type")
	}
	if charset, ok := params["charset"]; ok && !strings.EqualFold(charset, "utf-8") {
		return errors.New("ACME response is not UTF-8 JSON")
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, maxBytes+1))
	// Cancellation can race with a clean EOF, even for a partial body.
	// Check before decoding and before Close stops the HTTP client timer.
	if response.Request != nil {
		if ctxErr := response.Request.Context().Err(); ctxErr != nil {
			return ctxErr
		}
	}
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		return errors.New("cannot read ACME JSON response")
	}
	if int64(len(data)) > maxBytes {
		return errors.New("ACME JSON response is too large")
	}
	if !utf8.Valid(data) {
		return errors.New("ACME JSON response is not UTF-8")
	}
	schema := acmeUnknownObject
	switch target.(type) {
	case *acmeAPI.Directory:
		schema = acmeDirectoryObject
	case *acme.Account:
		schema = acmeAccountObject
	case *acmeOrdersResponse:
		schema = acmeOrdersObject
	case *genericACMEProblem:
		schema = acmeProblemObject
	case *acme.Order:
		schema = acmeOrderObject
	case *acme.Authorization:
		schema = acmeAuthorizationObject
	case *acme.Challenge:
		schema = acmeChallengeObject
	}
	if err := rejectDuplicateACMEJSONFields(data, schema); err != nil {
		return err
	}
	if err := json.Unmarshal(data, target); err != nil {
		return errors.New("ACME JSON response is malformed")
	}
	return nil
}

func rejectDuplicateACMEJSONFields(data []byte, schema acmeJSONObjectSchema) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	first, err := decoder.Token()
	if err != nil || first != json.Delim('{') {
		return errors.New("ACME JSON response is not an object")
	}
	count := 1
	if err := scanACMEJSONObject(decoder, 0, &count, schema); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return errors.New("ACME JSON response has trailing data")
	}
	return nil
}

func scanACMEJSONObject(decoder *json.Decoder, depth int, count *int, schema acmeJSONObjectSchema) error {
	if depth > maxGenericACMEJSONDepth {
		return errors.New("ACME JSON response is too deeply nested")
	}
	seen := make(map[string]struct{})
	for decoder.More() {
		keyToken, err := decoder.Token()
		key, ok := keyToken.(string)
		if err != nil || !ok {
			return errors.New("ACME JSON object has an invalid field")
		}
		*count += 1
		if *count > maxGenericACMEJSONTokens {
			return errors.New("ACME JSON response has too many tokens")
		}
		if _, exists := seen[key]; exists {
			return errors.New("ACME JSON response contains a duplicate field")
		}
		seen[key] = struct{}{}
		childSchema, err := acmeJSONFieldSchema(schema, key)
		if err != nil {
			return err
		}
		if err := scanACMEJSONValue(decoder, depth+1, count, childSchema); err != nil {
			return err
		}
	}
	if end, err := decoder.Token(); err != nil || end != json.Delim('}') {
		return errors.New("ACME JSON object is malformed")
	}
	return nil
}

func scanACMEJSONValue(decoder *json.Decoder, depth int, count *int, schema acmeJSONObjectSchema) error {
	if depth > maxGenericACMEJSONDepth || *count >= maxGenericACMEJSONTokens {
		return errors.New("ACME JSON response exceeds nesting or token limit")
	}
	token, err := decoder.Token()
	if err != nil {
		return errors.New("ACME JSON value is malformed")
	}
	*count += 1
	if schema == acmeBooleanValue {
		if _, ok := token.(bool); !ok {
			return errors.New("ACME JSON boolean field is invalid")
		}
	}
	switch token {
	case json.Delim('{'):
		return scanACMEJSONObject(decoder, depth, count, schema)
	case json.Delim('['):
		for decoder.More() {
			if err := scanACMEJSONValue(decoder, depth+1, count, schema); err != nil {
				return err
			}
		}
		if end, err := decoder.Token(); err != nil || end != json.Delim(']') {
			return errors.New("ACME JSON array is malformed")
		}
		return nil
	default:
		return nil
	}
}
