// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ra

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/rajson"
)

// Submitter uses the same pinned origin, root and expected subject as
// Observer, with a separate writer credential. The caller owns these
// objects and keeps them immutable during use.
type Submitter Observer

var (
	// ErrNotSubmitted indicates a local preflight refusal, before transport.
	ErrNotSubmitted = errors.New("RA submission refused locally")
	// ErrSubmissionUnknown requires observation with the original intention.
	// A rejection, conflict or outage can follow a durable reservation.
	ErrSubmissionUnknown = errors.New("RA effect unknown: observe the original operation without resubmitting")
)

// Submit sends one authenticated POST for ISSUE, REPLACE, REKEY or REVOKE.
// Persist the intention and mark it submitted before calling. Pass only the
// compact JWS, without a Bearer prefix. Never retry this call on uncertainty.
// Use a distinct Observer to reconcile by GET. No token is sent to that GET.
func (s Submitter) Submit(ctx context.Context, scope Scope, id string, request Request, token string) (*Receipt, error) {
	verifier := Observer(s)
	endpoint, err := verifier.endpoint()
	if err != nil || ctx == nil || ctx.Err() != nil || !validCompactToken(token) {
		return nil, ErrNotSubmitted
	}
	digest, err := observationDigest(scope, id, request)
	if err != nil {
		return nil, ErrNotSubmitted
	}
	body, err := json.Marshal(request)
	if err != nil || len(body) > MaxRequest {
		return nil, ErrNotSubmitted
	}
	path, success, state := SignPath, http.StatusCreated, "ISSUED"
	if request.Action == "REVOKE" {
		path, success, state = RevokePath, http.StatusOK, "REVOKED"
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.Origin+path, bytes.NewReader(body))
	if err != nil {
		return nil, ErrNotSubmitted
	}
	req.GetBody = nil
	req.Header.Set(IDHeader, id)
	req.Header.Set(ProvisionerHeader, scope.Provisioner)
	req.Header.Set(DigestHeader, digest)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cache-Control", "no-store")
	req.Header.Set("Authorization", "Bearer "+token)
	_, wire, err := verifier.exchange(ctx, endpoint, req, success)
	if err != nil {
		return nil, ErrSubmissionUnknown
	}
	var receipt Receipt
	if rajson.Decode(wire, &receipt) != nil || receipt.State != state ||
		verifier.VerifyReceipt(scope, id, request, &receipt, nil) != nil {
		return nil, ErrSubmissionUnknown
	}
	return &receipt, nil
}

// Reject noncanonical base64url and header delimiters before dispatch.
// Only the service authenticates the token and authorizes the operation.
func validCompactToken(token string) bool {
	if len(token) > 16384 || strings.Count(token, ".") != 2 {
		return false
	}
	for part := range strings.SplitSeq(token, ".") {
		decoded, err := encoding.DecodeString(part)
		if err != nil || len(decoded) == 0 || encoding.EncodeToString(decoded) != part {
			return false
		}
	}
	return true
}
