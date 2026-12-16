// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import "testing"

func TestMTCRequestBindingScope(t *testing.T) {
	base := mtcRequestBinding{
		Domain:           "bigfoot-ca/mtc/sign/v1",
		Origin:           "ca-log-1",
		Provisioner:      "provisioner-1",
		PrincipalIssuer:  "issuer-1",
		PrincipalSubject: "subject-1",
		IdempotencyKey:   [32]byte{1},
		CSR:              [32]byte{2},
		Options:          [32]byte{3},
	}
	want, err := base.digest()
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range []struct {
		name  string
		apply func(*mtcRequestBinding)
	}{
		{"domain", func(v *mtcRequestBinding) { v.Domain = "other-domain" }},
		{"origin", func(v *mtcRequestBinding) { v.Origin = "ca-log-2" }},
		{"provisioner", func(v *mtcRequestBinding) { v.Provisioner = "provisioner-2" }},
		{"issuer", func(v *mtcRequestBinding) { v.PrincipalIssuer = "issuer-2" }},
		{"subject", func(v *mtcRequestBinding) { v.PrincipalSubject = "subject-2" }},
		{"idempotency", func(v *mtcRequestBinding) { v.IdempotencyKey[0]++ }},
		{"CSR", func(v *mtcRequestBinding) { v.CSR[0]++ }},
		{"options", func(v *mtcRequestBinding) { v.Options[0]++ }},
	} {
		t.Run(change.name, func(t *testing.T) {
			candidate := base
			change.apply(&candidate)
			got, err := candidate.digest()
			if err != nil || got == want {
				t.Fatalf("request binding not separated: %x, %v", got, err)
			}
		})
	}
}
