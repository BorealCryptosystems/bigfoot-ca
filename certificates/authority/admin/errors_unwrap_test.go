// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package admin

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

func TestErrorUnwrapPreservesDiagnostics(t *testing.T) {
	native := &json.UnsupportedTypeError{Type: reflect.TypeOf(make(chan int))}
	err := WrapErrorISE(errors.Join(native, context.Canceled), "storage operation")
	var typed *json.UnsupportedTypeError
	if !errors.Is(err, native) || !errors.Is(err, context.Canceled) || !errors.As(err, &typed) || typed != native {
		t.Fatal("administration error hid its native or context cause")
	}
	if err.Unwrap() != err.Cause() || err.StatusCode() != http.StatusInternalServerError || !err.IsType(ErrorServerInternalType) {
		t.Fatal("legacy cause or public problem changed")
	}
	if !strings.Contains(err.Error(), "storage operation") {
		t.Fatal("existing diagnostic text lost")
	}
	wire, marshalErr := json.Marshal(err)
	if marshalErr != nil || strings.Contains(string(wire), "storage operation") || strings.Contains(string(wire), "context canceled") {
		t.Fatal("unwrap added an internal cause to serialized problem fields")
	}
	var absent *Error
	if absent.Unwrap() != nil || (&Error{}).Unwrap() != nil {
		t.Fatal("missing cause invented")
	}
}
