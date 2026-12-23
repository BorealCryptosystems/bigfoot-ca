// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package administrator

import (
	"errors"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/smallstep/linkedca"
)

func TestAdminRoleTransition(t *testing.T) {
	provs := provisioner.NewCollection(provisioner.Audiences{})
	c := NewCollection(provs)
	for _, name := range []string{"one", "two"} {
		p := &provisioner.ACME{Type: "ACME", Name: name}
		if err := provs.Store(p); err != nil {
			t.Fatal(err)
		}
		role := linkedca.Admin_ADMIN
		if name == "one" {
			role = linkedca.Admin_SUPER_ADMIN
		}
		if err := c.Store(&linkedca.Admin{Id: name, Subject: name, ProvisionerId: p.GetID(), Type: role}, p); err != nil {
			t.Fatal(err)
		}
	}
	super := &linkedca.Admin{Type: linkedca.Admin_SUPER_ADMIN}
	regular := &linkedca.Admin{Type: linkedca.Admin_ADMIN}
	for _, id := range []string{"missing", "one"} {
		if _, err := c.Update(id, regular); err == nil {
			t.Fatal("invalid demotion accepted")
		}
	}
	if _, err := c.Update("two", nil); err == nil {
		t.Fatal("missing role accepted")
	}
	if _, err := c.Update("two", &linkedca.Admin{}); err == nil {
		t.Fatal("invalid role accepted")
	}
	old, _ := c.LoadByID("two")
	failed := errors.New("storage failure")
	if _, err := c.UpdateWithPersistence("two", super, func(*linkedca.Admin) error { return failed }); !errors.Is(err, failed) {
		t.Fatal("persistence failure hidden")
	}
	if got, _ := c.LoadByID("two"); got != old || got.Type != linkedca.Admin_ADMIN || c.SuperCount() != 1 {
		t.Fatal("uncommitted promotion visible")
	}
	for _, test := range []struct {
		role  *linkedca.Admin
		count int
	}{{super, 2}, {super, 2}, {regular, 1}, {super, 2}} {
		got, err := c.Update("two", test.role)
		if err != nil || got.Type != test.role.Type || c.SuperCount() != test.count || c.SuperCountByProvisioner("two") != test.count-1 {
			t.Fatal("incorrect role counts")
		}
		loaded, _ := c.LoadBySubProv("two", "two")
		group, _ := c.LoadByProvisioner("two")
		page, _ := c.Find("two", 1)
		if loaded != got || len(group) != 1 || group[0] != got || len(page) != 1 || page[0] != got {
			t.Fatal("admin indexes diverged")
		}
		if old.Type != linkedca.Admin_ADMIN {
			t.Fatal("old reader snapshot was mutated")
		}
	}
	if err := c.Remove("two"); err != nil {
		t.Fatal(err)
	}
	if c.SuperCount() != 1 || c.SuperCountByProvisioner("two") != 0 || c.Remove("one") == nil {
		t.Fatal("last administrator protection broken")
	}
}
