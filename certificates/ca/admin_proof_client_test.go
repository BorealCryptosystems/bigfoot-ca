// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"net/http"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
)

func TestSLHAdminProofRouteInventory(t *testing.T) {
	for _, item := range slhAdminRoutePatterns {
		path := item.pattern
		for _, variable := range []string{
			"name", "id", "provisionerName", "reference", "keyID", "webhookName",
		} {
			path = strings.ReplaceAll(path, "{"+variable+"}", variable+"-value")
		}
		request, err := http.NewRequest(item.method,
			"https://ca.example.invalid/admin"+path+"?cursor=first", nil)
		if err != nil {
			t.Fatal(err)
		}
		route, parameters, err := slhAdminProofRoute(request)
		if err != nil || route != "admin:"+strings.ToLower(item.method)+":"+item.pattern ||
			parameters["query"] != "cursor=first" {
			t.Fatalf("route %s %s: %q %#v %v", item.method,
				item.pattern, route, parameters, err)
		}
	}
	for _, target := range []string{
		"https://ca.example.invalid/admin/admins?cursor=a&cursor=b",
		"https://ca.example.invalid/admin/admins/../policy",
		"https://ca.example.invalid/admin/unknown",
	} {
		request, err := http.NewRequest(http.MethodGet, target, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := slhAdminProofRoute(request); err == nil {
			t.Fatalf("invalid admin route was accepted: %s", target)
		}
	}
}

func TestSLHAdminProofRejectsLaterMTLSOption(t *testing.T) {
	_, signer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, err = NewAdminClient("https://ca.example.invalid",
		WithAdminSLHProofV1(api.SLHProofV1ClientInput{
			AuthenticationLeafDER: []byte{1},
			Signer:                signer, Issuer: "provisioner", AuthorityID: "authority",
			Policy: config.SLHProofPolicy{
				BodyBytes: 1024, ResponseBytes: 1024,
			},
		}),
		WithCertificate(tls.Certificate{Certificate: [][]byte{{1}}}))
	if err == nil || !strings.Contains(err.Error(), "mTLS") {
		t.Fatalf("admin proof accepted a later mTLS identity: %v", err)
	}
}

func TestSLHAdminProofRejectsEarlierMTLSOption(t *testing.T) {
	_, signer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, err = NewAdminClient("https://ca.example.invalid",
		WithCertificate(tls.Certificate{Certificate: [][]byte{{1}}}),
		WithAdminSLHProofV1(api.SLHProofV1ClientInput{
			AuthenticationLeafDER: []byte{1},
			Signer:                signer, Issuer: "provisioner", AuthorityID: "authority",
			Policy: config.SLHProofPolicy{
				BodyBytes: 1024, ResponseBytes: 1024,
			},
		}))
	if err == nil || !strings.Contains(err.Error(), "mTLS") {
		t.Fatalf("admin proof accepted an earlier mTLS identity: %v", err)
	}
}

func TestSLHAdminProofRejectsUnknownLengthGETBody(t *testing.T) {
	request, err := http.NewRequest(http.MethodGet,
		"https://ca.example.invalid/admin/admins",
		bytes.NewReader([]byte(`{"unexpected":true}`)))
	if err != nil {
		t.Fatal(err)
	}
	request.ContentLength = -1
	_, err = (&slhAdminProofTransport{base: http.DefaultTransport}).RoundTrip(request)
	if err == nil || !strings.Contains(err.Error(), "must not carry a body") {
		t.Fatalf("GET body with unknown length was accepted: %v", err)
	}
}

func TestSLHAdminProofRejectsUnboundedBodyLimit(t *testing.T) {
	_, signer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, err = NewAdminClient("https://ca.example.invalid",
		WithAdminSLHProofV1(api.SLHProofV1ClientInput{
			AuthenticationLeafDER: []byte{1},
			Signer:                signer, Issuer: "provisioner", AuthorityID: "authority",
			Policy: config.SLHProofPolicy{
				BodyBytes: int64(^uint64(0) >> 1), ResponseBytes: 1024,
			},
		}))
	if err == nil || !strings.Contains(err.Error(), "configuration is invalid") {
		t.Fatalf("admin proof accepted an unbounded body limit: %v", err)
	}
}
