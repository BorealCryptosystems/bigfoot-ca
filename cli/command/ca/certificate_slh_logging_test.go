// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/logging"
)

func slhTestLoggedHandler(t *testing.T, next http.Handler) (
	http.Handler, *bytes.Buffer, *bytes.Buffer,
) {
	t.Helper()
	textLogger, err := logging.New("ca", json.RawMessage(`{"format":"text"}`))
	if err != nil {
		t.Fatal(err)
	}
	jsonLogger, err := logging.New("ca", json.RawMessage(`{"format":"json"}`))
	if err != nil {
		t.Fatal(err)
	}
	textOutput := new(bytes.Buffer)
	jsonOutput := new(bytes.Buffer)
	textLogger.SetOutput(textOutput)
	jsonLogger.SetOutput(jsonOutput)
	return jsonLogger.Middleware(textLogger.Middleware(next)), textOutput, jsonOutput
}
