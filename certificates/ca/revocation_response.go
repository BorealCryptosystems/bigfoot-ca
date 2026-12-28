// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"errors"
	"io"
	"net/http"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/rajson"
	"github.com/google/uuid"
)

func canonicalIssuanceID(value string) bool {
	id, err := uuid.Parse(value)
	return err == nil && id != uuid.Nil && id.String() == value
}

func validateRevocationReference(request *api.RevokeRequest) error {
	if request == nil || request.IssuanceID != "" && !canonicalIssuanceID(request.IssuanceID) {
		message := errs.BadRequestPrefix + "revocation requires a request and a canonical nonzero issuance ID when specified."
		return &errs.Error{Status: http.StatusBadRequest, Err: errors.New(message), Msg: message}
	}
	return nil
}

// A request with an explicit identity requires that exact identity back.
// Reject partial or ambiguous observations instead of substituting defaults.
// An undecodable response does not imply that recording failed; never resend.
func readRevocationResponse(body io.ReadCloser, requestedID string) (*api.RevokeResponse, error) {
	data, readErr := readLimitedClientBody(body, maxClientResponseBytes)
	if err := errors.Join(readErr, body.Close()); err != nil {
		return nil, err
	}
	defer clear(data)
	var result api.RevokeResponse
	if err := rajson.Decode(data, &result); err != nil || result.Status != "ok" {
		return nil, errors.New("revocation recording unconfirmed: invalid response; do not resubmit")
	}
	if result.IssuanceID != "" || result.Published != nil || requestedID != "" {
		if !canonicalIssuanceID(result.IssuanceID) || result.Published == nil ||
			requestedID != "" && result.IssuanceID != requestedID {
			return nil, errors.New("revocation recording unconfirmed: unbound issuance or publication observation; do not resubmit")
		}
	}
	return &result, nil
}
