// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"net/http"
	"testing"

	"github.com/smallstep/linkedca"
)

func TestSLHProofV1AdminRoleAndParameters(t *testing.T) {
	regular := &linkedca.Admin{Type: linkedca.Admin_ADMIN}
	super := &linkedca.Admin{Type: linkedca.Admin_SUPER_ADMIN}
	target := SLHProofV1AdminTarget{
		Method: http.MethodGet,
		Route:  "admin:get:/admins/{id}",
		Parameters: map[string]string{
			"path:id": "first", "query": "cursor=a",
		},
	}
	if !slhProofV1AdminTargetValid(target) {
		t.Fatal("canonical admin target rejected")
	}
	badQuery := target
	badQuery.Parameters = map[string]string{
		"path:id": "first", "query": "limit=2&cursor=a",
	}
	if slhProofV1AdminTargetValid(badQuery) {
		t.Fatal("non-canonical query accepted")
	}
	badPath := target
	badPath.Parameters = map[string]string{"query": "cursor=a"}
	if slhProofV1AdminTargetValid(badPath) {
		t.Fatal("missing path parameter accepted")
	}
	if !slhProofV1AdminRoleAllows(regular, target) ||
		!slhProofV1AdminRoleAllows(super, target) {
		t.Fatal("admin GET role refused")
	}
	target.Method = http.MethodDelete
	target.Route = "admin:delete:/admins/{id}"
	if slhProofV1AdminRoleAllows(regular, target) ||
		!slhProofV1AdminRoleAllows(super, target) {
		t.Fatal("admin mutation role check is wrong")
	}
	if slhProofV1AdminRoleAllows(super, SLHProofV1AdminTarget{
		Method: http.MethodDelete,
		Route:  "admin:get:/admins/{id}",
	}) {
		t.Fatal("route method mismatch accepted")
	}
	if !slhProofV1ParametersEqual(target.Parameters,
		map[string]string{"query": "cursor=a", "path:id": "first"}) {
		t.Fatal("equal parameters rejected")
	}
	if slhProofV1ParametersEqual(target.Parameters,
		map[string]string{"query": "cursor=a", "path:other": "first"}) ||
		slhProofV1ParametersEqual(target.Parameters,
			map[string]string{"query": "cursor=b", "path:id": "first"}) {
		t.Fatal("substituted parameters accepted")
	}
}
