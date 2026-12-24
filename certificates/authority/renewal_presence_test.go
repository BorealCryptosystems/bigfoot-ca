// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"encoding/json"
	"testing"

	"github.com/smallstep/linkedca"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
)

func TestRenewalOverrideRoundTrip(t *testing.T) {
	for _, input := range []string{"{}", `{"disableRenewal":false}`, `{"disableRenewal":true}`} {
		t.Run(input, func(t *testing.T) {
			var claims linkedca.Claims
			if err := protojson.Unmarshal([]byte(input), &claims); err != nil {
				t.Fatal(err)
			}
			if (claims.DisableRenewal == nil) != (input == "{}") || claims.GetDisableRenewal() != (input == `{"disableRenewal":true}`) {
				t.Fatal("wire presence lost")
			}
			current, err := claimsToCertificates(&claims)
			if err != nil {
				t.Fatal(err)
			}
			local, err := json.Marshal(current)
			if err != nil {
				t.Fatal(err)
			}
			var parsed provisioner.Claims
			if err := json.Unmarshal(local, &parsed); err != nil {
				t.Fatal(err)
			}
			stored, err := json.Marshal(claimsToLinkedca(&parsed))
			if err != nil {
				t.Fatal(err)
			}
			var loaded linkedca.Claims
			if err := json.Unmarshal(stored, &loaded); err != nil {
				t.Fatal(err)
			}
			blob, err := proto.Marshal(&loaded)
			if err != nil {
				t.Fatal(err)
			}
			var receipt linkedca.Claims
			if err := proto.Unmarshal(blob, &receipt); err != nil {
				t.Fatal(err)
			}
			output, err := protojson.Marshal(&receipt)
			if err != nil || string(output) != input {
				t.Fatalf("renewal claim changed to %s: %v", output, err)
			}
		})
	}
}
