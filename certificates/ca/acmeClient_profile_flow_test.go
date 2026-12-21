// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmeAPI "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/api"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
)

// This is a client unit test: the transport records the request at the ACME
// boundary. Server issuance and persisted order behavior have separate tests.
func TestGenericOrderProfileSignedRequestAndResponse(t *testing.T) {
	const origin = "https://ca.example.test"
	const nonceURL = origin + "/acme/nonce"
	const newOrderURL = origin + "/acme/new-order"
	const orderURL = origin + "/acme/order/1"
	identifiers := []acme.Identifier{{Type: acme.DNS, Value: "subscriber.example.test"}}

	for _, tc := range []struct {
		name              string
		profile           string
		advertised        bool
		otherAdvertised   bool
		responseProfile   string
		wantSignedRequest bool
		wantUncertain     bool
	}{
		{name: "default", wantSignedRequest: true},
		{
			name: "mtcshortlived", profile: "mtcshortlived", advertised: true,
			responseProfile: "mtcshortlived", wantSignedRequest: true,
		},
		{
			name: "profile1", profile: "profile1", advertised: true,
			responseProfile: "profile1", wantSignedRequest: true,
		},
		{
			name: "tls-server-auth", profile: "tls-server-auth", advertised: true,
			responseProfile: "tls-server-auth", wantSignedRequest: true,
		},
		{
			name: "abc-xyz", profile: "abc-xyz", advertised: true,
			responseProfile: "abc-xyz", wantSignedRequest: true,
		},
		{name: "not advertised", profile: "profile1", otherAdvertised: true},
		{name: "missing metadata", profile: "profile1"},
		{name: "malformed", profile: "a/b", advertised: true},
		{name: "too long", profile: strings.Repeat("a", 65), advertised: true},
		{
			name: "different response", profile: "profile1", advertised: true,
			responseProfile: "profile2", wantSignedRequest: true, wantUncertain: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key, err := newACMEAccountKey("ES256")
			if err != nil {
				t.Fatal(err)
			}
			var requests int
			var signedPayload map[string]json.RawMessage
			transport := clientTransportFunc(func(request *http.Request) (*http.Response, error) {
				switch request.URL.String() {
				case nonceURL:
					return &http.Response{
						StatusCode: http.StatusNoContent,
						Header:     http.Header{"Replay-Nonce": {"dGVzdA"}},
						Body:       io.NopCloser(strings.NewReader("")),
						Request:    request,
					}, nil
				case newOrderURL:
					requests++
					if request.Method != http.MethodPost || request.Header.Get("Content-Type") != "application/jose+json" {
						t.Errorf("newOrder was not sent as a signed POST")
					}
					raw, err := io.ReadAll(request.Body)
					if err != nil {
						t.Errorf("cannot read newOrder JWS: %v", err)
					}
					var envelope struct {
						Protected string `json:"protected"`
						Signature string `json:"signature"`
					}
					if err := json.Unmarshal(raw, &envelope); err != nil ||
						envelope.Protected == "" || envelope.Signature == "" {
						t.Errorf("newOrder JWS envelope is invalid: %v", err)
					}
					signed, err := jose.ParseSigned(string(raw))
					if err != nil {
						t.Errorf("cannot parse newOrder JWS: %v", err)
					} else if err := signed.Claims(key.Public().Key, &signedPayload); err != nil {
						t.Errorf("newOrder JWS signature is invalid: %v", err)
					}
					body, err := json.Marshal(acme.Order{
						Status:      acme.StatusPending,
						Identifiers: identifiers,
						FinalizeURL: origin + "/acme/finalize/1",
						Profile:     tc.responseProfile,
					})
					if err != nil {
						return nil, err
					}
					return &http.Response{
						StatusCode: http.StatusCreated,
						Header: http.Header{
							"Content-Type": {"application/json"},
							"Location":     {orderURL},
						},
						Body:    io.NopCloser(strings.NewReader(string(body))),
						Request: request,
					}, nil
				default:
					t.Errorf("unexpected ACME request: %s", request.URL)
					return nil, errors.New("unexpected ACME request")
				}
			})
			client := &ACMEClient{
				Key:             key,
				kid:             origin + "/acme/account/1",
				acc:             &acme.Account{Status: acme.StatusValid},
				dirLoc:          origin + "/acme/directory",
				dir:             &acmeAPI.Directory{NewNonce: nonceURL, NewOrder: newOrderURL},
				strictResources: true,
				client:          &http.Client{Transport: transport},
			}
			if tc.advertised {
				client.dir.Meta = &acmeAPI.Meta{Profiles: map[string]string{
					tc.profile: origin + "/profiles/description",
				}}
			} else if tc.otherAdvertised {
				client.dir.Meta = &acmeAPI.Meta{Profiles: map[string]string{
					"mtcshortlived": origin + "/profiles/mtcshortlived",
				}}
			}
			order, err := client.NewGenericOrderWithProfileContext(context.Background(), identifiers, "", tc.profile)
			if tc.wantUncertain {
				var uncertain *ACMEOrderCreationUncertainError
				if !errors.As(err, &uncertain) || uncertain.OrderURL != orderURL {
					t.Fatalf("different profile did not preserve uncertain order URL: %v", err)
				}
			} else if tc.wantSignedRequest {
				if err != nil || order == nil || order.Profile != tc.responseProfile {
					t.Fatalf("valid order rejected or profile changed: %#v, %v", order, err)
				}
			} else if err == nil {
				t.Fatal("unavailable profile accepted")
			}
			if (requests == 1) != tc.wantSignedRequest {
				t.Fatalf("signed newOrder requests = %d", requests)
			}
			if !tc.wantSignedRequest {
				return
			}
			encoded, present := signedPayload["profile"]
			if tc.profile == "" {
				if present {
					t.Fatalf("default newOrder included a profile: %s", encoded)
				}
			} else if !present || string(encoded) != `"`+tc.profile+`"` {
				t.Fatalf("signed newOrder profile = %s, present = %v", encoded, present)
			}
		})
	}
}
