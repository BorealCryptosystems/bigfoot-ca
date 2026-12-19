// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package acme

import (
	"context"
	"errors"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
)

type recordingCAAChecker struct {
	names []string
	err   error
}

func (checker *recordingCAAChecker) Check(_ context.Context, name string,
	_ []string) error {
	checker.names = append(checker.names, name)
	return checker.err
}

func TestCheckOrderCAAOptionalAndStrict(t *testing.T) {
	identifiers := []Identifier{
		{Type: DNS, Value: "first.example"},
		{Type: IP, Value: "192.0.2.1"},
		{Type: DNS, Value: "second.example"},
	}
	if err := checkOrderCAA(context.Background(), identifiers,
		&provisioner.ACME{}); err != nil {
		t.Fatalf("disabled CAA blocked private issuance: %v", err)
	}
	active := &provisioner.ACME{CaaIdentities: []string{"ca.example"}}
	if err := checkOrderCAA(context.Background(), identifiers, active); err == nil {
		t.Fatal("active CAA accepted missing resolver")
	}
	checker := new(recordingCAAChecker)
	ctx := NewCAACheckerContext(context.Background(), checker)
	if err := checkOrderCAA(ctx, identifiers, active); err != nil {
		t.Fatalf("authorized CAA blocked issuance: %v", err)
	}
	if len(checker.names) != 2 || checker.names[0] != "first.example" ||
		checker.names[1] != "second.example" {
		t.Fatalf("CAA did not check every DNS identifier: %#v", checker.names)
	}
	checker.err = errors.New("DNS indeterminate")
	if err := checkOrderCAA(ctx, identifiers, active); err == nil {
		t.Fatal("active CAA accepted indeterminate DNS")
	} else {
		var acmeErr *Error
		if !errors.As(err, &acmeErr) ||
			acmeErr.Type != NewError(ErrorCaaType, "").Type {
			t.Fatalf("wrong CAA refusal: %v", err)
		}
	}
}
