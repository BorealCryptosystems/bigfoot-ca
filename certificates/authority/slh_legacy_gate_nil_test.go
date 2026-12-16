// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
)

func TestSLHLegacyGateRejectsMissingAuthorityConfiguration(t *testing.T) {
	for _, authority := range []*Authority{
		nil,
		{},
		{config: &config.Config{}},
	} {
		if _, err := authority.authorizeToken(context.Background(), "invalid"); err == nil {
			t.Fatal("token authorized without authority configuration")
		}
		request := httptest.NewRequest(http.MethodGet, "/admin/admins", nil)
		if _, err := authority.AuthorizeAdminToken(request, "invalid"); err == nil {
			t.Fatal("admin token authorized without authority configuration")
		}
	}
	authority := &Authority{config: &config.Config{
		AuthorityConfig: &config.AuthConfig{},
	}}
	if _, err := authority.authorizeToken(nil, "invalid"); err == nil {
		t.Fatal("token authorized without context")
	}
	if _, err := authority.AuthorizeAdminToken(nil, "invalid"); err == nil {
		t.Fatal("admin token authorized without request")
	}
}
