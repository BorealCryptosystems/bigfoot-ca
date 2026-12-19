// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"errors"
	"strconv"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
)

func TestValidateLoadedCAAProvisioners(t *testing.T) {
	for _, tc := range []struct {
		name      string
		pages     map[string]provisioner.List
		next      map[string]string
		findError error
		wantError bool
	}{
		{name: "disabled", pages: map[string]provisioner.List{"": {&provisioner.ACME{}}}},
		{name: "active on second page", pages: map[string]provisioner.List{
			"": {&provisioner.ACME{}}, "next": {&provisioner.ACME{CaaIdentities: []string{"ca.example"}}},
		}, next: map[string]string{"": "next"}, wantError: true},
		{name: "pagination stuck", pages: map[string]provisioner.List{"": {&provisioner.ACME{}}},
			next: map[string]string{"": "next", "next": "next"}, wantError: true},
		{name: "storage failure", findError: errors.New("unavailable"), wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validateLoadedCAAProvisioners(func(cursor string, _ int) (provisioner.List, string, error) {
				if tc.findError != nil {
					return nil, "", tc.findError
				}
				return tc.pages[cursor], tc.next[cursor], nil
			})
			if (err != nil) != tc.wantError {
				t.Fatalf("validateLoadedCAAProvisioners() error = %v, wantError %t", err, tc.wantError)
			}
		})
	}
}

func TestValidateLoadedCAAProvisionersBoundsPages(t *testing.T) {
	count := 0
	err := validateLoadedCAAProvisioners(func(_ string, _ int) (provisioner.List, string, error) {
		count++
		return provisioner.List{&provisioner.ACME{}}, strconv.Itoa(count), nil
	})
	if err == nil || count != maxCAAProvisionerPages {
		t.Fatalf("unbounded pagination accepted: calls=%d err=%v", count, err)
	}
}
