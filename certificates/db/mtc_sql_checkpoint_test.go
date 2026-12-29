// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
)

func TestMTCSQLCheckpointRolePreservesDomainIdentities(t *testing.T) {
	caID := []byte{1}
	origin, err := certificate.LogOrigin(caID, 1)
	if err != nil {
		t.Fatal(err)
	}
	role := mtcSQLCheckpointRole{
		Version:                 3,
		Role:                    "mtc",
		CAID:                    caID,
		MirrorID:                []byte{2},
		CAPublicHash:            bytes.Repeat([]byte{1}, 32),
		MirrorPublicHash:        bytes.Repeat([]byte{2}, 32),
		LogNumber:               1,
		Origin:                  origin,
		ProvisionerID:           "mtc-test",
		ViewDatabase:            "view",
		ViewDomainID:            bytes.Repeat([]byte{3}, 32),
		LifecycleStateDomainID:  bytes.Repeat([]byte{4}, 32),
		LifecycleAnchorDomainID: bytes.Repeat([]byte{5}, 32),
	}
	encoded, err := json.Marshal(role)
	if err != nil || !validMTCSQLCheckpointRole(encoded, origin) {
		t.Fatalf("valid SQL checkpoint role with domain identities was rejected: %v", err)
	}
	for _, test := range []struct {
		name   string
		change func(*mtcSQLCheckpointRole)
	}{
		{name: "missing view domain", change: func(v *mtcSQLCheckpointRole) {
			v.ViewDomainID = nil
		}},
		{name: "missing lifecycle anchor", change: func(v *mtcSQLCheckpointRole) {
			v.LifecycleAnchorDomainID = nil
		}},
		{name: "duplicate domains", change: func(v *mtcSQLCheckpointRole) {
			v.LifecycleAnchorDomainID = v.ViewDomainID
		}},
		{name: "foreign origin", change: func(v *mtcSQLCheckpointRole) {
			v.Origin = "foreign"
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			changed := role
			test.change(&changed)
			wire, err := json.Marshal(changed)
			if err != nil {
				t.Fatal(err)
			}
			if validMTCSQLCheckpointRole(wire, origin) {
				t.Fatal("invalid SQL checkpoint role was accepted")
			}
		})
	}
	unknown := append(append([]byte(nil), encoded[:len(encoded)-1]...),
		[]byte(`,"unexpected":true}`)...)
	if validMTCSQLCheckpointRole(unknown, origin) {
		t.Fatal("unknown SQL checkpoint role field was accepted")
	}
}

func TestMTCSQLFamilyCheckpointScope(t *testing.T) {
	origin, err := certificate.LogOrigin([]byte{1}, 1)
	if err != nil {
		t.Fatal(err)
	}
	role := mtcSQLCheckpointRole{
		AuthorityID: "authority", LocalSchema: "local", LocalIssuerHash: bytes.Repeat([]byte{9}, 32),
		KEMSchema: "kem", Version: 3, Role: "mtc", CAID: []byte{1}, MirrorID: []byte{2},
		CAPublicHash: bytes.Repeat([]byte{1}, 32), MirrorPublicHash: bytes.Repeat([]byte{2}, 32),
		LogNumber: 1, LastLogNumber: 3, Origin: origin, ProvisionerID: "mtc-test",
		ViewDatabase: "view", ViewDomainID: bytes.Repeat([]byte{3}, 32),
		ViewTarget: "view-target", ViewValueTarget: "view-value-target",
	}
	wire, err := json.Marshal(role)
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]bool{}
	for number := uint16(1); number <= 3; number++ {
		selected, err := certificate.LogOrigin(role.CAID, number)
		if err != nil {
			t.Fatal(err)
		}
		if !validMTCSQLCheckpointRole(wire, selected) {
			t.Fatal("family role refused")
		}
		key, err := checkpointKeyForRole(wire, selected)
		if err != nil {
			t.Fatal(err)
		}
		if keys[string(key)] || string(key) == MTCSQLConfirmedCheckpointKey {
			t.Fatal("checkpoint namespaces alias")
		}
		keys[string(key)] = true
	}
	prefix := origin[:len(origin)-1]
	for _, invalid := range []string{"", prefix + "0", prefix + "4", prefix + "01", prefix + "+1", prefix + "65536", "foreign.0.1"} {
		if validMTCSQLCheckpointRole(wire, invalid) {
			t.Fatalf("invalid origin accepted: %s", invalid)
		}
		if _, err := checkpointKeyForRole(wire, invalid); err == nil {
			t.Fatal("invalid origin has a checkpoint key")
		}
	}
	role.LastLogNumber = 0
	wire, err = json.Marshal(role)
	if err != nil {
		t.Fatal(err)
	}
	key, err := checkpointKeyForRole(wire, origin)
	if err != nil || string(key) != MTCSQLConfirmedCheckpointKey {
		t.Fatal("single-log key changed", err)
	}
	unknown := append(append([]byte{}, wire[:len(wire)-1]...), []byte(`,"unexpected":true}`)...)
	if _, err := checkpointKeyForRole(unknown, origin); err == nil {
		t.Fatal("unknown role field accepted")
	}
}
