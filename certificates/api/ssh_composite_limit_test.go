// Copyright 2026 BorealCryptosystems. Licensed under Apache-2.0.

package api

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/sshpop"
)

func TestSSHCompositeRequestSize(t *testing.T) {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"` + sshpop.Algorithm44 + `","typ":"JWT"}`))
	limit := sshpop.DefaultCertificateLimit
	maxToken, err := sshpop.MaxTokenBytes(limit)
	if err != nil {
		t.Fatal(err)
	}
	compact := header + "." + strings.Repeat("a", int(maxToken)-len(header)-2) + ".s"
	if err := checkSSHCompositeRequestSize(compact, nil, limit); err == nil {
		t.Fatal("token above derived maximum accepted")
	}
	if err := checkSSHCompositeRequestSize(header+".e30.s", make([]byte, limit+1), limit); err == nil {
		t.Fatal("replacement key above certificate limit accepted")
	}
	if err := checkSSHCompositeRequestSize("legacy-token", make([]byte, limit+1), limit); err != nil {
		t.Fatalf("classical request changed by composite bound: %v", err)
	}
}
