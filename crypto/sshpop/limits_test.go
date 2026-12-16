// Copyright 2026 BorealCryptosystems. Licensed under Apache-2.0.

package sshpop

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestMaxTokenBytesCoversBothAlgorithms(t *testing.T) {
	limit := DefaultCertificateLimit
	maxToken, err := MaxTokenBytes(limit)
	if err != nil {
		t.Fatal(err)
	}
	for _, algorithm := range []string{Algorithm44, Algorithm87} {
		headerBytes, err := json.Marshal(header{Algorithm: algorithm, Type: "JWT",
			KeyID:  "SHA256:0123456789012345678901234567890123456789012",
			SSHPOP: base64.StdEncoding.EncodeToString(make([]byte, limit))})
		if err != nil {
			t.Fatal(err)
		}
		headerSegment := base64.RawURLEncoding.EncodeToString(headerBytes)
		claimsSegment := base64.RawURLEncoding.EncodeToString(make([]byte, limit))
		sigSegment := base64.RawURLEncoding.EncodeToString(make([]byte, maxSignatureBytes))
		length := len(headerSegment) + 1 + len(claimsSegment) + 1 + len(sigSegment)
		if int64(length) > maxToken {
			t.Fatalf("%s computed token %d exceeds bound %d", algorithm, length, maxToken)
		}
	}
	if _, err := MaxTokenBytes(0); err == nil {
		t.Fatal("zero certificate limit accepted")
	}
	if IsComposite(strings.Repeat("x", int(maxToken)+1)+".e30.sig", limit) {
		t.Fatal("oversized noncomposite header classified as composite")
	}
}
