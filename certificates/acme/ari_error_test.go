// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package acme

import (
	"net/http"
	"testing"
)

func TestAlreadyReplacedProblem(t *testing.T) {
	problem := NewError(ErrorAlreadyReplacedType, "prior certificate is reserved")
	if problem.StatusCode() != http.StatusConflict ||
		problem.Type != "urn:ietf:params:acme:error:alreadyReplaced" {
		t.Fatalf("unexpected replacement conflict problem: %#v", problem)
	}
}
