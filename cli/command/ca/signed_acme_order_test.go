// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"os"
	"runtime"
	"strings"
	"testing"

	client "github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
)

func checkSignedOrderFiles(t *testing.T, service, account, reference string) []byte {
	t.Helper()
	for _, path := range []string{account, reference} {
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
			t.Fatal("missing or unprotected ACME credential or order reference")
		}
	}
	data, err := os.ReadFile(reference)
	if err != nil || bytes.Count(data, []byte("\n")) != 1 ||
		client.ValidateKEMOrderURL(service+"/acme/test/directory", strings.TrimSuffix(string(data), "\n")) != nil {
		t.Fatal("missing or invalid ACME order reference")
	}
	credential, err := os.ReadFile(account)
	if err != nil || bytes.Count(credential, []byte(".")) != 4 || bytes.Contains(credential, []byte("{")) {
		t.Fatal("missing encrypted ACME account")
	}
	return credential
}
