// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package transport

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func TestGenericTrustPolicyExplicitRevocationChoice(t *testing.T) {
	now := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	caID := []byte{0x81, 0xfd, 0x59, 1}
	policy := GenericTrustPolicyV1{
		FormatVersion: 1,
		PolicyVersion: 1,
		AuthorityID:   "example.test",
		ExpiresAt:     now.Add(time.Hour).Unix(),
		Distribution:  "none",
		CAID:          caID,
		LogNumber:     1,
		Mode:          certificate.TrustDirectKey,
		CAPublic:      key.Public().(*mldsa.PublicKey).Bytes(),
		Cosigners: []GenericPolicyCosigner{{
			ID:        caID,
			Role:      "issuer",
			Algorithm: "ML-DSA-44",
			Public:    key.Public().(*mldsa.PublicKey).Bytes(),
			Required:  true,
		}},
		MinimumValid: 1,
		Revocation:   "not-required",
		Purpose:      x509.ExtKeyUsageServerAuth,
		DNSName:      "example.test",
		Limits:       certificate.DefaultLimits(),
	}
	encode := func(value GenericTrustPolicyV1) []byte {
		t.Helper()
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	_, trust, err := DecodeGenericTrustPolicyV1(encode(policy), now, 1<<20)
	if err != nil || trust.Certificate.Revocation != certificate.RevocationByPolicyNotRequired {
		t.Fatalf("explicit no-CRL policy rejected: %v", err)
	}
	if _, _, err := EncodeGenericTrustPolicyV1(policy, now, 1<<20); err != nil {
		t.Fatalf("explicit no-CRL policy cannot be pinned: %v", err)
	}

	for name, mutate := range map[string]func(*GenericTrustPolicyV1){
		"missing choice": func(value *GenericTrustPolicyV1) {
			value.Revocation = ""
		},
		"unknown choice": func(value *GenericTrustPolicyV1) {
			value.Revocation = "optional"
		},
		"CRL data without requirement": func(value *GenericTrustPolicyV1) {
			value.CRLDER = []byte{1}
		},
		"CRL bounds without requirement": func(value *GenericTrustPolicyV1) {
			value.MaxCRLBytes = 1
		},
		"required CRL absent": func(value *GenericTrustPolicyV1) {
			value.Revocation = "crl"
		},
		"required CRL malformed": func(value *GenericTrustPolicyV1) {
			value.Revocation = "crl"
			value.CRLDER = []byte{1}
			value.MaxCRLBytes = 10
			value.MaxCRLEntries = 1
		},
	} {
		t.Run(name, func(t *testing.T) {
			invalid := policy
			mutate(&invalid)
			if _, _, err := DecodeGenericTrustPolicyV1(encode(invalid), now, 1<<20); err == nil {
				t.Fatal("invalid revocation policy accepted")
			}
		})
	}
	duplicateChoice := bytes.Replace(encode(policy), []byte(`"Revocation":"not-required"`),
		[]byte(`"Revocation":"not-required","Revocation":"crl"`), 1)
	if _, _, err := DecodeGenericTrustPolicyV1(duplicateChoice, now, 1<<20); err == nil {
		t.Fatal("duplicate revocation field accepted")
	}
}
