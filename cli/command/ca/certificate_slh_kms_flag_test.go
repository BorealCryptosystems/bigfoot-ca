// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/sha256"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urfave/cli"
)

func testSLHKMSFlagRefusesLocalKey(t *testing.T, certPath, keyPath,
	passwordPath string,
) {
	t.Helper()
	certBefore, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	keyBefore, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	certHash := sha256.Sum256(certBefore)
	keyHash := sha256.Sum256(keyBefore)
	clear(keyBefore)
	folder := t.TempDir()
	for _, operation := range []string{"renew", "rekey"} {
		t.Run(operation, func(t *testing.T) {
			output := filepath.Join(folder, operation+".crt")
			set := flag.NewFlagSet("slh-kms-local", flag.ContinueOnError)
			set.String("kms", "", "")
			set.String("password-file", "", "")
			set.String("out", "", "")
			set.String("out-cert", "", "")
			set.String("private-key", "", "")
			set.Bool("force", false, "")
			args := []string{
				"--kms=softkms:",
				"--password-file=" + passwordPath,
				"--force",
			}
			if operation == "renew" {
				args = append(args, "--out="+output)
			} else {
				args = append(args, "--out-cert="+output,
					"--private-key="+keyPath)
			}
			args = append(args, certPath, keyPath)
			if err := set.Parse(args); err != nil {
				t.Fatal(err)
			}
			ctx := cli.NewContext(cli.NewApp(), set, nil)
			var operationError error
			if operation == "renew" {
				operationError = renewCertificateAction(ctx)
			} else {
				operationError = rekeyCertificateAction(ctx)
			}
			if operationError == nil || !strings.Contains(operationError.Error(), "--kms") {
				t.Fatalf("local key ignored explicit KMS selection: %v", operationError)
			}
			if _, statErr := os.Stat(output); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("refused KMS operation wrote certificate: %v", statErr)
			}
		})
	}
	certAfter, err := os.ReadFile(certPath)
	if err != nil || sha256.Sum256(certAfter) != certHash {
		t.Fatalf("refused KMS operation changed certificate: %v", err)
	}
	keyAfter, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if sha256.Sum256(keyAfter) != keyHash {
		t.Fatalf("refused KMS operation changed key: %v", err)
	}
	clear(keyAfter)
}
