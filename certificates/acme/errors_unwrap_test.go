// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package acme

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestErrorUnwrapPreservesProblem(t *testing.T) {
	for _, cause := range []error{context.Canceled, context.DeadlineExceeded} {
		problem := WrapErrorISE(fmt.Errorf("private storage detail: %w", cause), "cannot store nonce")
		var found *Error
		if !errors.Is(problem, cause) || !errors.As(fmt.Errorf("outer: %w", problem), &found) || found != problem {
			t.Fatal("ACME error lost its typed cause or identity")
		}
		if problem.Status != 500 || problem.Type != NewError(ErrorServerInternalType, "").Type {
			t.Fatal("internal error changed public classification")
		}
		wire, err := json.Marshal(problem)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(wire), "private storage detail") || strings.Contains(string(wire), cause.Error()) {
			t.Fatal("private cause leaked into public problem")
		}
		if !errors.Is(problem.Cause(), cause) {
			t.Fatal("legacy cause changed")
		}
	}
	if (*Error)(nil).Unwrap() != nil || (&Error{Detail: "public"}).Unwrap() != nil {
		t.Fatal("empty internal cause invented")
	}
}
