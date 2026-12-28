// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package cautils

import (
	"errors"
	"fmt"
	"io"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/google/uuid"
)

// ReportIssuanceResult preserves the reference from a received native response
// after the caller has finished validating and storing its certificate and any
// private key it owns. A
// reference grants neither read access nor permission to repeat the request.
// If local handling failed, the reference accompanies that error instead of a
// success line. Responses without a reference retain their existing behavior.
// The caller owns output; this function neither closes it nor writes secrets.
func ReportIssuanceResult(output io.Writer, response *api.SignResponse, resultErr error) error {
	if response == nil {
		if resultErr != nil {
			return resultErr
		}
		return &issuanceResultError{
			message: "missing certificate response; do not resubmit",
			cause:   resultErr,
		}
	}
	if response.IssuanceID == "" {
		return resultErr
	}
	id, err := uuid.Parse(response.IssuanceID)
	if err != nil || id == uuid.Nil || id.String() != response.IssuanceID {
		return &issuanceResultError{
			message: "invalid issuance reference in certificate response; do not resubmit",
			cause:   resultErr,
		}
	}
	if resultErr == nil {
		if output == nil {
			resultErr = errors.New("issuance output unavailable")
		} else {
			_, resultErr = fmt.Fprintf(output, "Issuance %s.\n", id)
		}
	}
	if resultErr != nil {
		return &issuanceResultError{
			message: fmt.Sprintf("Received issuance %s; local result handling failed; do not resubmit", id),
			cause:   resultErr,
		}
	}
	return nil
}

// The CLI must display the operation reference even if a nested error provides
// its own Message method. Unwrap preserves cancellation and local I/O causes.
type issuanceResultError struct {
	message string
	cause   error
}

func (e *issuanceResultError) Error() string {
	if e.cause == nil {
		return e.message
	}
	return e.message + ": " + e.cause.Error()
}

func (e *issuanceResultError) Message() string { return e.Error() }
func (e *issuanceResultError) Unwrap() error   { return e.cause }
