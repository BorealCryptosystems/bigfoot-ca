// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/google/uuid"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
)

// IssuanceError preserves the server's reference to a reserved issuance whose
// outcome was not delivered. It does not assert that a certificate was issued.
// IssuanceID is an opaque reference, not a read credential or a retry token.
// Callers must not repeat the mutation. Unwrap preserves the API error, its
// HTTP status and its request ID for errors.As.
type IssuanceError struct {
	IssuanceID string
	cause      *errs.Error
}

func (e *IssuanceError) Error() string {
	return fmt.Sprintf("%s [issuanceId=%s; Do not resubmit]", e.cause.Error(), e.IssuanceID)
}

// Message preserves the reference for clients that display a friendly error.
// Otherwise errors.As can select the underlying API message and discard the
// only reference available to reconcile the interrupted operation.
func (e *IssuanceError) Message() string {
	return fmt.Sprintf("%s [issuanceId=%s; Do not resubmit]", e.cause.Message(), e.IssuanceID)
}

func (e *IssuanceError) Unwrap() error {
	return e.cause
}

func (e *IssuanceError) StatusCode() int {
	return e.cause.StatusCode()
}

// data has already been bounded by the caller's response limit. The ordinary
// API error type stays unchanged for responses without an issuance reference.
func decodeCAError(response *http.Response, data []byte) error {
	// Some routes intentionally return only an HTTP refusal. Preserve that
	// status instead of replacing it with a JSON syntax error. An empty body
	// provides no issuance reference and is never permission to repeat a write.
	if len(bytes.TrimSpace(data)) == 0 {
		message := fmt.Sprintf("CA returned HTTP %d (%s) without an error body", response.StatusCode, http.StatusText(response.StatusCode))
		return &errs.Error{
			Status:    response.StatusCode,
			Err:       errors.New(message),
			Msg:       message,
			RequestID: response.Header.Get("X-Request-Id"),
		}
	}
	apiErr := new(errs.Error)
	if err := json.Unmarshal(data, apiErr); err != nil {
		return fmt.Errorf("failed decoding CA error response: %w", err)
	}
	apiErr.RequestID = response.Header.Get("X-Request-Id")
	id, err := issuanceErrorReference(data)
	if err != nil {
		return err
	}
	if id == "" {
		// An incomplete or contradictory JSON object must not erase the
		// transport status or produce an empty operator diagnostic. Keep the
		// fallback constant rather than reflecting the malformed body.
		if apiErr.Status != response.StatusCode || strings.TrimSpace(apiErr.Error()) == "" {
			message := fmt.Sprintf("CA returned HTTP %d (%s) without a valid error object", response.StatusCode, http.StatusText(response.StatusCode))
			return &errs.Error{
				Status:    response.StatusCode,
				Err:       errors.New(message),
				Msg:       message,
				RequestID: response.Header.Get("X-Request-Id"),
			}
		}
		return apiErr
	}
	if response.StatusCode != http.StatusServiceUnavailable || apiErr.Status != response.StatusCode {
		return errors.New("invalid CA issuance error status")
	}
	return &IssuanceError{IssuanceID: id, cause: apiErr}
}

// Reject ambiguous spellings and duplicate fields in a reference-bearing
// error. Never normalize an invalid reference into a seemingly valid one.
func issuanceErrorReference(data []byte) (string, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	start, err := decoder.Token()
	if err != nil || start != json.Delim('{') {
		return "", errors.New("invalid CA error object")
	}
	seen := make(map[string]bool)
	var reference json.RawMessage
	ambiguous := false
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return "", errors.New("invalid CA error field")
		}
		name, ok := token.(string)
		if !ok {
			return "", errors.New("invalid CA error field")
		}
		var value json.RawMessage
		if decoder.Decode(&value) != nil {
			return "", errors.New("invalid CA error value")
		}
		key := strings.ToLower(name)
		if key == "status" || key == "message" || key == "issuanceid" {
			canonical := key
			if key == "issuanceid" {
				canonical = "issuanceId"
				reference = value
			}
			ambiguous = ambiguous || seen[key] || name != canonical
			seen[key] = true
		}
	}
	if _, err := decoder.Token(); err != nil {
		return "", errors.New("invalid CA error object")
	}
	if reference == nil {
		return "", nil
	}
	var id string
	if ambiguous || json.Unmarshal(reference, &id) != nil {
		return "", errors.New("invalid CA issuance error reference")
	}
	parsed, err := uuid.Parse(id)
	if err != nil || parsed == uuid.Nil || parsed.String() != id {
		return "", errors.New("invalid CA issuance error reference")
	}
	return id, nil
}
