// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/rajson"
)

// IssuerAdminError preserves an unavailable or refused administrative request.
// HTTPStatus is zero when transport or decoding failed without a verified error.
// An unavailable service does not by itself prove that no effect occurred.
type IssuerAdminError struct {
	HTTPStatus int
	RequestID  string
	cause      error
}

func (e *IssuerAdminError) Error() string   { return e.cause.Error() }
func (e *IssuerAdminError) Message() string { return e.Error() }
func (e *IssuerAdminError) Unwrap() error   { return e.cause }
func (e *IssuerAdminError) StatusCode() int { return e.HTTPStatus }

// OperationExitStatus uses the CLI's existing refusal (2), unavailable (3) and
// unknown-outcome (4) statuses. An applied activation with failed cleanup is
// reported as unavailable, never as a successful command or a safe retry.
func (e *IssuerAdminError) OperationExitStatus() int {
	if e.HTTPStatus >= 400 && e.HTTPStatus < 500 && e.HTTPStatus != 408 && e.HTTPStatus != 429 {
		return 2
	}
	return 3
}

// IssuerAdminOutcomeUnknownError means a mutation's result was not established.
// Unwrap preserves cancellation, transport errors or the verified HTTP error.
// Observe state without resubmitting the mutation.
type IssuerAdminOutcomeUnknownError struct{ cause error }

func (e *IssuerAdminOutcomeUnknownError) Error() string {
	return fmt.Sprintf("%v [outcome=unknown; Do not resubmit]", e.cause)
}
func (e *IssuerAdminOutcomeUnknownError) Message() string          { return e.Error() }
func (e *IssuerAdminOutcomeUnknownError) Unwrap() error            { return e.cause }
func (e *IssuerAdminOutcomeUnknownError) OperationExitStatus() int { return 4 }

// IssuerActivationCleanupError carries the exact activated revision when the
// server reports a subsequent cleanup failure. Activation must not be repeated.
type IssuerActivationCleanupError struct {
	Activated IssuerRevisionResult
	cause     *IssuerAdminError
}

func (e *IssuerActivationCleanupError) Error() string {
	return fmt.Sprintf("%v [outcome=activated; revision=%d; candidate=%s; Do not resubmit]", e.cause, e.Activated.Revision, e.Activated.Candidate)
}
func (e *IssuerActivationCleanupError) Message() string          { return e.Error() }
func (e *IssuerActivationCleanupError) Unwrap() error            { return e.cause }
func (e *IssuerActivationCleanupError) OperationExitStatus() int { return 3 }

func unknownIssuerAdminOutcome(err error) error {
	return &IssuerAdminOutcomeUnknownError{cause: err}
}

func (c *AdminClient) issuerAdminCall(ctx context.Context, method, route string, query url.Values, input, output any) error {
	if err := adminRequestContext(ctx); err != nil {
		return err
	}
	var body []byte
	var err error
	if input != nil {
		body, err = json.Marshal(input)
		if err != nil {
			return err
		}
		limit := 4096
		if route == "issuer-populations" {
			limit = authority.IssuerPlanImportLimit
		}
		if strings.HasPrefix(route, "issuer-plans/") && strings.HasSuffix(route, "/apply") {
			limit = authority.IssuerPlanApplyLimit
		} else if strings.HasPrefix(route, "issuer-plans/") && strings.HasSuffix(route, "/import") {
			limit = authority.IssuerPlanImportLimit
		}
		if len(body) > limit {
			return errors.New("issuer administration request exceeds server limit")
		}
	}
	u := c.endpoint.ResolveReference(&url.URL{Path: path.Join(adminURLPrefix, route), RawQuery: query.Encode()})
	token, err := c.generateAdminToken(u)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(body))
	if err != nil {
		return err
	}
	if token != "" {
		req.Header.Set("Authorization", token)
	}
	if input != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	mutation := issuerAdminMutation(route)
	failure := func(err error) error {
		if mutation {
			return unknownIssuerAdminOutcome(err)
		}
		return &IssuerAdminError{cause: err}
	}
	// Do not invoke retryOnError, even when configured by a caller. The original
	// request alone determines this result, including authentication failures.
	response, err := c.client.Do(req)
	if err != nil {
		return failure(clientError(err))
	}
	limit := maxClientResponseBytes
	if route == "issuer-populations" && response.StatusCode == http.StatusOK {
		limit = authority.IssuerPlanImportLimit
	}
	if strings.HasPrefix(route, "issuer-plans/") && response.StatusCode == http.StatusOK {
		limit = authority.IssuerPlanImportLimit
	}
	data, readErr := readLimitedClientBody(response.Body, limit)
	closeErr := response.Body.Close()
	if readErr != nil {
		return failure(readErr)
	}
	if closeErr != nil {
		return failure(closeErr)
	}
	if response.StatusCode >= 400 {
		decoded, err := decodeIssuerAdminError(response, data, route)
		if err != nil {
			return failure(err)
		}
		return decoded
	}
	if response.StatusCode != http.StatusOK {
		return failure(errors.New("unexpected issuer administration status"))
	}
	if err := decodeIssuerAdminSuccess(data, output); err != nil {
		return failure(err)
	}
	return nil
}

// Require the public envelope fields before interpreting zero-value booleans
// or counters as an observation. Unknown top-level fields and aliases cannot
// silently change the meaning of an exact administration response.
func decodeIssuerAdminSuccess(data []byte, output any) error {
	var required, optional []string
	switch output.(type) {
	case *authority.PopulationView:
		required = []string{"authority", "revision", "at", "action"}
		optional = []string{"fingerprint", "plan", "plans", "approval", "activation", "groups", "counts", "members", "moves", "before", "restrictions", "exceptions", "findings", "timeline", "selection", "decision", "summary", "inventory", "exposure", "cursor", "assumptions"}
	case *authority.IssuerPlanView:
		required = []string{"name", "id", "version", "authority", "epoch", "base", "previous", "state", "intent", "adopted"}
		optional = []string{"rehearsal", "draftCRL", "authorization", "evidenceSHA256", "approvalSHA256", "requiredReplicas", "localReplica", "currentLocalObligations", "anchorSHA256", "publicKeySHA256", "csr", "before", "after", "fingerprint", "candidate", "revision"}
	case *IssuerRevisionResult:
		required = []string{"revision", "candidate"}
	case *authority.RevisionView:
		required = []string{"authority", "epoch", "revision", "candidate", "policySHA256", "issuers"}
		optional = []string{"maxPopulationPrincipals", "acme", "acmeProfileWarnings", "renewal", "bindings", "policies", "revocation", "admissible", "revocationLosses"}
	case *authority.ImpactPage:
		required = []string{"items"}
		optional = []string{"cursor"}
	case *authority.IssuanceView:
		required = []string{"issuanceId", "generation", "serial", "state", "delivery", "version", "keySHA256", "keyVersion", "blocked", "authority", "epoch", "revision", "revoked", "covered"}
		optional = []string{"certificateSHA256", "crlNumber", "crlSHA256"}
	default:
		return errors.New("unsupported issuer administration response")
	}
	invalid := errors.New("invalid issuer administration response")
	if !utf8.Valid(data) {
		return invalid
	}
	d := json.NewDecoder(bytes.NewReader(data))
	if token, err := d.Token(); err != nil || token != json.Delim('{') {
		return invalid
	}
	seen := make(map[string]bool)
	for d.More() {
		token, err := d.Token()
		name, ok := token.(string)
		if err != nil || !ok || seen[name] || !slices.Contains(required, name) && !slices.Contains(optional, name) {
			return invalid
		}
		seen[name] = true
		var raw json.RawMessage
		if err := d.Decode(&raw); err != nil || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) && slices.Contains(required, name) && name != "items" {
			return invalid
		}
		if name == "maxPopulationPrincipals" {
			var limit int
			if json.Unmarshal(raw, &limit) != nil || limit < 1 || limit > 2147483647 {
				return invalid
			}
		}
	}
	if token, err := d.Token(); err != nil || token != json.Delim('}') {
		return invalid
	}
	if _, err := d.Token(); err != io.EOF {
		return invalid
	}
	for _, name := range required {
		if !seen[name] {
			return invalid
		}
	}
	if err := json.Unmarshal(data, output); err != nil {
		return invalid
	}
	return nil
}

func decodeIssuerAdminError(response *http.Response, data []byte, route string) (error, error) {
	var wire struct {
		Status    int    `json:"status"`
		Message   string `json:"message"`
		Type      string `json:"type"`
		Detail    string `json:"detail"`
		Outcome   string `json:"outcome"`
		Revision  uint64 `json:"revision"`
		Candidate string `json:"candidate"`
	}
	if err := rajson.Decode(data, &wire); err != nil || wire.Message == "" || wire.Status != 0 && wire.Status != response.StatusCode {
		return nil, errors.New("invalid issuer administration error response")
	}
	out := &IssuerAdminError{HTTPStatus: response.StatusCode, RequestID: response.Header.Get("X-Request-Id"), cause: errors.New(wire.Message)}
	switch wire.Outcome {
	case "":
		if wire.Revision != 0 || wire.Candidate != "" {
			return nil, errors.New("unbound activation result")
		}
		if issuerAdminMutation(route) && (response.StatusCode >= 500 || response.StatusCode == 408 || response.StatusCode == 429) {
			return unknownIssuerAdminOutcome(out), nil
		}
	case "unknown":
		if response.StatusCode != 503 || wire.Revision != 0 || wire.Candidate != "" {
			return nil, errors.New("invalid uncertain administration outcome")
		}
		return unknownIssuerAdminOutcome(out), nil
	case "activated":
		if route != "issuer-revisions/activate" || response.StatusCode != 503 || !issuerAdminCounter(wire.Revision) || !issuerAdminDigest(wire.Candidate) {
			return nil, errors.New("invalid activated administration outcome")
		}
		return &IssuerActivationCleanupError{Activated: IssuerRevisionResult{Revision: wire.Revision, Candidate: wire.Candidate}, cause: out}, nil
	default:
		return nil, errors.New("unknown issuer administration outcome")
	}
	return out, nil
}

func issuerAdminMutation(route string) bool {
	return route == "issuer-populations" || route == "issuer-plans" || strings.HasPrefix(route, "issuer-plans/") && strings.Count(route, "/") == 2 || route == "issuer-revisions/activate"
}
