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
	if request == nil || response.GetId() == "" || request.GetId() != "" && (request.Id != response.Id || request.AuthorityId != response.AuthorityId) || request.Name != response.GetName() || request.Type != response.GetType() {
		return errors.New("unexpected provisioner receipt identity")
	}
	renewal := func(p *linkedca.Provisioner) (bool, bool) {
		c := p.GetClaims()
		return c != nil && c.DisableRenewal != nil, c.GetDisableRenewal()
	}
	wantSet, want := renewal(request)
	if set, value := renewal(response); set != wantSet || value != want {
		return errors.New("renewal override differs from the submitted claims")
	}
	if !admin.HasProfileControls(request) {
		return nil
	}
	revision := admin.ProfileRevision(response)
	if revision == "" || revision == admin.ProfileRevision(request) {
		return errors.New("unexpected profile policy receipt revision")
	}
	expected := proto.Clone(request).(*linkedca.Provisioner)
	if err := admin.SetProfileReceipt(expected, revision); err != nil {
		return err
	}
	if !proto.Equal(expected.Details, response.Details) {
		return errors.New("profile policy receipt differs from the submitted details")
	}
	return nil
}
