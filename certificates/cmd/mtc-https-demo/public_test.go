// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
)

func TestPublicDemoRejectsMissingPinnedState(t *testing.T) {
	_, err := verifyPublicDemo(context.Background(), demoPublicOptions{
		StateConfig: "missing-state",
		StateAnchor: "missing-anchor",
	}, nil, certificate.Trust{}, nil, nil, nil, nil)
	if err == nil {
		t.Fatal("accepted public identity without pinned state and bounds")
	}
}
