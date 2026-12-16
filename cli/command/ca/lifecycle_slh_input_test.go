// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func TestSLHLifecycleInputBounds(t *testing.T) {
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128s, slhdsa.Pure)
	if err != nil {
		t.Fatal(err)
	}
	key, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	root, err := composite.CreateSLHCertificateFromIssuer(&x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "root"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}, nil, key.PublicKey(), key, composite.DERLimits{
		MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000,
	})
	if err != nil {
		t.Fatal(err)
	}
	first := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root})
	data := append(bytes.Clone(first), first...)
	path := filepath.Join(t.TempDir(), "chain.pem")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	chain, _, selected, err := slhLifecycleInput(path, int64(len(data)))
	if err != nil || !selected || len(chain) != 2 {
		t.Fatalf("exact limit: selected=%v chain=%d err=%v", selected, len(chain), err)
	}
	_, _, selected, err = slhLifecycleInput(path, int64(len(data)-1))
	if !selected || err == nil {
		t.Fatal("oversized SLH bundle was not refused")
	}
	large := append(bytes.Clone(first), bytes.Repeat([]byte(" "), 2<<20)...)
	if err := os.WriteFile(path, large, 0600); err != nil {
		t.Fatal(err)
	}
	_, _, selected, err = slhLifecycleInput(path, 1<<20)
	if !selected || err == nil {
		t.Fatal("low configured ceiling did not refuse SLH bundle")
	}
}
