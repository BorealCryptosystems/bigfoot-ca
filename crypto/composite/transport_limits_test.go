// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"bytes"
	"encoding/pem"
	"testing"
)

func TestTransportCertificateFramingBoundary(t *testing.T) {
	chain := make([][]byte, MaxTransportCertificates)
	for i := range chain {
		chain[i] = []byte{1}
	}
	chain[0] = make([]byte, MaxTransportChainDERBytes-(MaxTransportCertificates-1))
	if err := CheckTransportChain(chain); err != nil {
		t.Fatalf("chain at Go TLS Certificate boundary: %v", err)
	}
	chain[0] = append(chain[0], 1)
	if err := CheckTransportChain(chain); err == nil {
		t.Fatal("chain one byte beyond Go TLS Certificate boundary accepted")
	}
	if err := CheckTransportChain(nil); err == nil {
		t.Fatal("empty chain accepted")
	}
	tooMany := append(chain, []byte{1})
	if err := CheckTransportChain(tooMany); err == nil {
		t.Fatal("chain with 34 certificates accepted")
	}
}

func TestTransportPEMProbeCoversLargestObject(t *testing.T) {
	der := bytes.Repeat([]byte{1}, MaxTransportChainDERBytes)
	encoded := append([]byte{0, 0, 0, 0}, pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: der,
	})...)
	if len(encoded) > MaxTransportPEMObjectBytes {
		t.Fatalf("canonical PEM plus BOM is %d bytes, probe is %d", len(encoded), MaxTransportPEMObjectBytes)
	}
	crlf := bytes.ReplaceAll(encoded, []byte("\n"), []byte("\r\n"))
	if len(crlf) > MaxTransportPEMObjectBytes {
		t.Fatalf("CRLF PEM plus BOM is %d bytes, probe is %d", len(crlf), MaxTransportPEMObjectBytes)
	}
}

func TestTransportPEMBundleBoundCoversFramedChain(t *testing.T) {
	chain := make([][]byte, MaxTransportCertificates)
	for i := range chain {
		chain[i] = []byte{1}
	}
	chain[0] = bytes.Repeat([]byte{1}, MaxTransportChainDERBytes-(MaxTransportCertificates-1))
	if err := CheckTransportChain(chain); err != nil {
		t.Fatal(err)
	}
	var encoded []byte
	for _, der := range chain {
		encoded = append(encoded, pem.EncodeToMemory(&pem.Block{
			Type: "CERTIFICATE", Bytes: der,
		})...)
	}
	if len(encoded) > MaxTransportPEMBundleBytes {
		t.Fatalf("canonical PEM bundle is %d bytes, bound is %d", len(encoded), MaxTransportPEMBundleBytes)
	}
	crlf := bytes.ReplaceAll(encoded, []byte("\n"), []byte("\r\n"))
	if len(crlf) > MaxTransportPEMBundleBytes {
		t.Fatalf("CRLF PEM bundle is %d bytes, bound is %d", len(crlf), MaxTransportPEMBundleBytes)
	}
}
