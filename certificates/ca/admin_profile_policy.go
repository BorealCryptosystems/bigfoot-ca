// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin"
	"github.com/smallstep/linkedca"
	"google.golang.org/protobuf/proto"
)

// A successful HTTP status is insufficient when an older peer drops a
// protected field. The caller must reconcile a rejected receipt by reading it.
func verifyProfileResponse(request, response *linkedca.Provisioner) error {
	if !admin.HasProfileControls(request) {
		return nil
	}
	revision := admin.ProfileRevision(response)
	if revision == "" || revision == admin.ProfileRevision(request) || response.GetId() == "" ||
		request.GetId() != "" && (request.Id != response.Id || request.AuthorityId != response.AuthorityId) ||
		request.Name != response.GetName() || request.Type != response.GetType() {
		return errors.New("unexpected profile policy receipt identity or revision")
	}
	expected := proto.Clone(request.Details).(*linkedca.ProvisionerDetails)
	if ac := expected.GetACME(); ac != nil {
		ac.KemRevision = revision
		ac.DisableKem = false
		ac.DisableSignaturePolicy = false
	} else if jwk := expected.GetJWK(); jwk != nil {
		jwk.PolicyRevision = revision
		jwk.DisableSignaturePolicy = false
	}
	if !proto.Equal(expected, response.Details) {
		return errors.New("profile policy receipt differs from the submitted details")
	}
	return nil
}
