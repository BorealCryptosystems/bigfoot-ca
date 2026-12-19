// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/smallstep/linkedca"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
)

type testCAAProvisionerChecker struct{}

func (testCAAProvisionerChecker) Check(context.Context, string, []string) error {
	return nil
}

func TestCreateProvisionerRejectsUnenforceableCAA(t *testing.T) {
	prov := &linkedca.Provisioner{
		Id: "acme", Name: "acme", Type: linkedca.Provisioner_ACME,
		Details: &linkedca.ProvisionerDetails{
			Data: &linkedca.ProvisionerDetails_ACME{
				ACME: &linkedca.ACMEProvisioner{CaaIdentities: []string{"ca.example"}},
			},
		},
	}
	body, err := protojson.Marshal(prov)
	if err != nil {
		t.Fatal(err)
	}
	mockMustAuthority(t, &mockAdminAuthority{
		MockStoreProvisioner: func(context.Context, *linkedca.Provisioner) error {
			t.Fatal("stored unenforceable CAA provisioner")
			return nil
		},
	})
	request := httptest.NewRequest(http.MethodPost, "/admin/provisioners", strings.NewReader(string(body)))
	response := httptest.NewRecorder()
	CreateProvisioner(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400: %s", response.Code, response.Body.String())
	}
}

func TestValidateCAAProvisionerConfiguration(t *testing.T) {
	prov := &linkedca.Provisioner{
		Details: &linkedca.ProvisionerDetails{
			Data: &linkedca.ProvisionerDetails_ACME{
				ACME: &linkedca.ACMEProvisioner{CaaIdentities: []string{"ca.example"}},
			},
		},
	}
	if err := validateCAAProvisionerConfiguration(context.Background(), prov); err == nil {
		t.Fatal("accepted CAA provisioner without configured resolver")
	}
	ctx := acme.NewCAACheckerContext(context.Background(), testCAAProvisionerChecker{})
	if err := validateCAAProvisionerConfiguration(ctx, prov); err != nil {
		t.Fatal(err)
	}
	prov.GetDetails().GetACME().CaaIdentities = nil
	if err := validateCAAProvisionerConfiguration(context.Background(), prov); err != nil {
		t.Fatalf("disabled CAA unexpectedly requires resolver: %v", err)
	}
}
