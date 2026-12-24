// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"encoding/json"
	"fmt"
	"reflect"
	"testing"

	"github.com/smallstep/linkedca"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
)

func TestNativePolicyRoundTrip(t *testing.T) {
	for _, name := range []string{"X5C", "K8sSA", "OIDC", "AWS", "GCP", "Azure", "Nebula", "SCEP"} {
		t.Run(name, func(t *testing.T) {
			data := fmt.Sprintf(`[{"type":%q,"name":"holder","policyRevision":"test-revision","signaturePolicy":{"allowedProfiles":["ECDSA","RSA"],"allowedOperations":["issue"],"allowedRSABits":[3072],"allowedECDSACurves":["P-384"],"allowedKeyUsages":["digitalSignature"],"allowedExtendedKeyUsages":["serverAuth"]}}]`, name)
			var list provisioner.List
			if err := json.Unmarshal([]byte(data), &list); err != nil || len(list) != 1 {
				t.Fatalf("decode provisioner: %v", err)
			}
			initial, revision, ok := provisioner.SignedSubjectSettings(list[0])
			if !ok || revision != "test-revision" || initial == nil || initial.Validate(false) != nil {
				t.Fatal("configuration lost a restriction")
			}
			linked, err := ProvisionerToLinkedca(list[0])
			if err != nil {
				t.Fatal(err)
			}
			if !admin.HasProfileControls(linked) || !admin.SupportsSignaturePolicy(linked) || admin.ProfileRevision(linked) != revision {
				t.Fatal("unprotected adapter")
			}
			wire, err := protojson.Marshal(linked)
			if err != nil {
				t.Fatal(err)
			}
			var decoded linkedca.Provisioner
			if err := protojson.Unmarshal(wire, &decoded); err != nil || !proto.Equal(linked, &decoded) {
				t.Fatalf("wire conversion: %v", err)
			}
			stored, err := json.Marshal(decoded.Details.GetData())
			if err != nil {
				t.Fatal(err)
			}
			decoded.Details, err = admin.UnmarshalProvisionerDetails(decoded.Type, stored)
			if err != nil {
				t.Fatal(err)
			}
			converted, err := ProvisionerToCertificates(&decoded)
			if err != nil {
				t.Fatal(err)
			}
			final, rev, ok := provisioner.SignedSubjectSettings(converted)
			if !ok || rev != revision || !reflect.DeepEqual(final, initial) {
				t.Fatal("lost restrictions in persisted details")
			}
			if err := admin.SetSignaturePolicy(&decoded, nil, true); err != nil || !admin.DisablesSignaturePolicy(&decoded) {
				t.Fatal("disable request lost")
			}
			if err := admin.SetProfileReceipt(&decoded, "next"); err != nil || admin.DisablesSignaturePolicy(&decoded) || !admin.HasProfileControls(&decoded) || admin.ProfileRevision(&decoded) != "next" {
				t.Fatal("invalid disabled receipt")
			}
			decoded.Type = linkedca.Provisioner_SSHPOP
			if _, err := ProvisionerToCertificates(&decoded); err == nil || admin.SupportsSignaturePolicy(&decoded) {
				t.Fatal("adapter type confusion")
			}
		})
	}
}
