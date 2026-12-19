// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package acme

import (
	"strings"
	"testing"
)

func TestValidateClassicSQLCertificateData(t *testing.T) {
	const valid = `{"provisioner":{"id":"provisioner","name":"CA before reload","type":"ACME"},"ra":{"authorityId":"upstream"}}`
	if err := ValidateClassicSQLCertificateData([]byte(valid), "provisioner"); err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string]string{
		"missing":             "",
		"wrong provisioner":   `{"provisioner":{"id":"other","name":"CA","type":"ACME"}}`,
		"missing attribution": `{}`,
		"duplicate member":    `{"provisioner":{"id":"provisioner","id":"provisioner","name":"CA","type":"ACME"}}`,
		"unknown member":      `{"provisioner":{"id":"provisioner","name":"CA","type":"ACME"},"secret":"x"}`,
		"trailing JSON":       valid + `{}`,
		"oversized":           strings.Repeat("x", maxClassicSQLCertificateDataBytes+1),
	} {
		t.Run(name, func(t *testing.T) {
			if err := ValidateClassicSQLCertificateData([]byte(raw), "provisioner"); err == nil {
				t.Fatal("invalid certificate attribution was accepted")
			}
		})
	}
}
