// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"testing"
)

func TestMTCLifecycleGenerationTrustSource(t *testing.T) {
	valid := MTCLifecycleConfig{TrustMode: "generation", CRLSource: "published", InstancePinFile: "instance.json", InstancePinDigest: make([]byte, 32), MaxActiveLandmarks: 256}
	if err := valid.validateTrustSource(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*MTCLifecycleConfig){
		"implicit CRL":        func(c *MTCLifecycleConfig) { c.CRLSource = "" },
		"unknown CRL":         func(c *MTCLifecycleConfig) { c.CRLSource = "network" },
		"missing CRL file":    func(c *MTCLifecycleConfig) { c.CRLSource = "file" },
		"unexpected CRL file": func(c *MTCLifecycleConfig) { c.CRLFile = "crl.der" },
		"missing file":        func(c *MTCLifecycleConfig) { c.InstancePinFile = "" },
		"missing digest":      func(c *MTCLifecycleConfig) { c.InstancePinDigest = nil },
		"short digest":        func(c *MTCLifecycleConfig) { c.InstancePinDigest = make([]byte, 31) },
		"legacy file":         func(c *MTCLifecycleConfig) { c.PolicyFile = "old.json" },
		"legacy digest":       func(c *MTCLifecycleConfig) { c.PolicyDigest = make([]byte, 32) },
		"unknown mode":        func(c *MTCLifecycleConfig) { c.TrustMode = "unknown" },
		"implicit mode":       func(c *MTCLifecycleConfig) { c.TrustMode = "" },
		"unbounded landmarks": func(c *MTCLifecycleConfig) { c.MaxActiveLandmarks = 257 },
	} {
		t.Run(name, func(t *testing.T) {
			bad := valid
			change(&bad)
			if err := bad.validateTrustSource(); err == nil {
				t.Fatal("ambiguous or invalid trust source accepted")
			}
		})
	}
	file := valid
	file.CRLSource, file.CRLFile = "file", "current.crl"
	if err := file.validateTrustSource(); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{
		`{"mtc":{"lifecycle":{"trustMode":"generation","instancePinFile":"pin.json","instancePinDigest":"AA==","crlSource":"file","crlFile":"crl.der"}}}`,
	} {
		if err := checkProfileJSON(bytes.NewBufferString(raw)); err != nil {
			t.Fatal("new configuration fields not wired into strict JSON parser", err)
		}
	}
	for _, raw := range []string{
		`{"mtc":{"lifecycle":{"crlSource":"file","CRLSource":"published"}}}`,
		`{"mtc":{"lifecycle":{"trustMode":"generation","trustMode":""}}}`,
		`{"mtc":{"lifecycle":{"trustMode":"generation","TrustMode":""}}}`,
		`{"mtc":{"lifecycle":{"stateStore":{"type":"bbolt","type":"badgerv1"}}}}`,
		`{"mtc":{"lifecycle":{"anchorStore":{"dataSource":"one","DataSource":"two"}}}}`,
	} {
		if err := checkProfileJSON(bytes.NewBufferString(raw)); err == nil {
			t.Fatal("ambiguous lifecycle JSON accepted", raw)
		}
	}
}
