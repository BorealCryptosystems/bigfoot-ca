// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
)

func TestDirectMLKEMCSRIsExplicitlyRejected(t *testing.T) {
	for _, profile := range []mlkem.Profile{
		mlkem.MLKEM512, mlkem.MLKEM768, mlkem.MLKEM1024,
	} {
		t.Run(string(profile), func(t *testing.T) {
			key, err := mlkem.Generate(profile)
			if err != nil {
				t.Fatal(err)
			}
			defer key.Destroy()
			publicKey, err := key.PublicKey()
			if err != nil {
				t.Fatal(err)
			}
			spki, err := mlkem.MarshalSPKI(publicKey)
			if err != nil {
				t.Fatal(err)
			}
			info, err := asn1.Marshal(struct {
				Version   int
				Subject   asn1.RawValue
				PublicKey asn1.RawValue
			}{
				Version:   0,
				Subject:   asn1.RawValue{FullBytes: []byte{0x30, 0x00}},
				PublicKey: asn1.RawValue{FullBytes: spki},
			})
			if err != nil {
				t.Fatal(err)
			}
			der, err := asn1.Marshal(struct {
				Info      asn1.RawValue
				Algorithm asn1.RawValue
				Signature asn1.BitString
			}{
				Info: asn1.RawValue{FullBytes: info},
				Algorithm: asn1.RawValue{FullBytes: []byte{
					0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86,
					0x48, 0xce, 0x3d, 0x04, 0x03, 0x02,
				}},
				Signature: asn1.BitString{Bytes: []byte{0}, BitLength: 8},
			})
			if err != nil {
				t.Fatal(err)
			}
			encoded, err := json.Marshal(string(pem.EncodeToMemory(&pem.Block{
				Type: "CERTIFICATE REQUEST", Bytes: der,
			})))
			if err != nil {
				t.Fatal(err)
			}
			var request CertificateRequest
			if err := request.UnmarshalJSON(encoded); err == nil ||
				!strings.Contains(err.Error(), "ACME PoP-01") {
				t.Fatalf("ML-KEM direct CSR error = %v", err)
			}
		})
	}
}
