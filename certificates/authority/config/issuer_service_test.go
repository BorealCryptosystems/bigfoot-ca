// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestConfiguredIssuerPlanParsing(t *testing.T) {
	f := planSetup(t)
	doc := f.doc("active")
	doc["db"] = planJSON{"type": "bbolt", "dataSource": "authority.db"}
	doc["crl"] = planJSON{"enabled": true}
	doc["serviceTLS"] = planJSON{"cert": "service.crt", "key": "service.key", "root": "service-root.crt"}
	valid := planBytes(t, doc)
	cfg, err := ParseConfigurationBytes(valid, "ca.json")
	checkPlan(t, err)
	if !cfg.HasIssuerPlan() || cfg.IntermediateCert != "" || cfg.IntermediateKey != "" {
		t.Fatal("explicit selection requires a legacy CA key")
	}
	_, err = cfg.ConfiguredIssuerPlan()
	checkPlan(t, err)
	for _, change := range [][2]string{
		{`"issuers":`, `"issuers":[],"issuers":`},
		{`"issuers":`, `"Issuers":`},
		{`"issuerBindings":`, `"issuerBindings":null,"issuerBindings":`},
		{`"issuerBindings":`, `"IssuerBindings":`},
		{`"issuers":`, `"crt":"","issuers":`},
		{`"issuers":`, `"key":"","issuers":`},
		{`"issuers":`, `"kms":{},"issuers":`},
		{`"authorityId":`, `"authorityId":"00000000-0000-0000-0000-000000000000","unused":`},
		{`"state":"active"`, `"state":"unknown"`},
		{`"provisioner":"service"`, `"provisioner":"foreign"`},
		{`"enabled":true`, `"enabled":false`},
	} {
		t.Run(change[1], func(t *testing.T) {
			mutated := bytes.Replace(valid, []byte(change[0]), []byte(change[1]), 1)
			if bytes.Equal(mutated, valid) {
				t.Fatal("unexercised input")
			}
			if _, err := ParseConfigurationBytes(mutated, "ca.json"); err == nil {
				t.Fatal("ambiguous or inconsistent service selection accepted")
			}
		})
	}
	for _, field := range []string{"issuers", "issuerBindings", "db", "crl", "serviceTLS"} {
		t.Run("missing-"+field, func(t *testing.T) {
			var incomplete planJSON
			checkPlan(t, json.Unmarshal(valid, &incomplete))
			delete(incomplete, field)
			if _, err := ParseConfigurationBytes(planBytes(t, incomplete), "ca.json"); err == nil {
				t.Fatal("incomplete service selection accepted")
			}
		})
	}
}
