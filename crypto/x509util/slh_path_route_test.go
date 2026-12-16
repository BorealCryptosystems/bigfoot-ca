// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package x509util

import (
	"bytes"
	"encoding/pem"
	"os"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

func TestSLHPathRouteUsesCompositePreflight(t *testing.T) {
	data, err := os.ReadFile("../slhx509/testdata/slh-dsa-sha2-128s-self.pem")
	if err != nil {
		t.Fatal(err)
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		t.Fatal("invalid public certificate fixture")
	}
	options := composite.ChainOptions{
		DERLimits:       composite.DERLimits{MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000},
		MaxCertificates: 2,
		MaxCRLs:         1,
	}
	route, err := composite.ClassifyPathEvidence(block.Bytes,
		[][]byte{block.Bytes}, nil, options)
	if err != nil || route != composite.PathRouteSLH {
		t.Fatalf("SLH path route = %d, %v", route, err)
	}
}
