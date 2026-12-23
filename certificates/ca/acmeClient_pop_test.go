// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmeAPI "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/api"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
)

func poPClientRequest(t *testing.T) (*mlkem.PrivateKey, acmeAPI.NewOrderRequest, []byte) {
	t.Helper()
	key, err := mlkem.Generate(mlkem.MLKEM512)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	public, err := key.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	spki, err := mlkem.MarshalSPKI(public)
	if err != nil {
		t.Fatal(err)
	}
	req := acmeAPI.NewOrderRequest{
		Identifiers: []acme.Identifier{{Type: acme.DNS, Value: "example.test"}, {Type: acme.PoP}},
		PopKey:      base64.RawURLEncoding.EncodeToString(spki),
	}
	wire, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	return key, req, wire
}

func TestPoPClientBinding(t *testing.T) {
	key, req, wire := poPClientRequest(t)
	client := &ACMEClient{dir: &acmeAPI.Directory{}}
	if _, err := client.checkPoPNewOrder(wire); err == nil {
		t.Fatal("PoP used without discovery")
	}
	client.dir.Meta = &acmeAPI.Meta{PopSupported: true}
	request, err := client.checkPoPNewOrder(wire)
	if err != nil || request == nil {
		t.Fatalf("PoP discovery not recognized: %v", err)
	}
	order := &acme.Order{
		Identifiers: []acme.Identifier{req.Identifiers[1], req.Identifiers[0]},
		PopKey:      req.PopKey, Status: acme.StatusPending,
		AuthorizationURLs: []string{"https://ca.example/a", "https://ca.example/b"},
		FinalizeURL:       "https://ca.example/finalize",
	}
	if !matchesPoPNewOrder(request, order) {
		t.Fatal("matching order rejected")
	}
	order.Identifiers[1].Value = "other.test"
	if matchesPoPNewOrder(request, order) {
		t.Fatal("substituted name accepted")
	}
	order.Identifiers[1].Value = "example.test"
	order.PopKey = ""
	if matchesPoPNewOrder(request, order) {
		t.Fatal("missing order key accepted")
	}
	challenge := &acme.Challenge{
		Type: acme.POP01, Status: acme.StatusPending, URL: "https://ca.example/ch",
		Key: req.PopKey, ChallengeCiphertext: "AQ",
	}
	if err := client.ValidateKEMChallenge(challenge, key, wire); err == nil {
		t.Fatal("truncated ciphertext accepted")
	}
	other, otherReq, _ := poPClientRequest(t)
	if err := client.ValidateKEMChallenge(challenge, other, wire); err == nil || !strings.Contains(err.Error(), "local subject key") {
		t.Fatalf("different local key: %v", err)
	}
	challenge.Key = otherReq.PopKey
	if err := client.ValidateKEMChallenge(challenge, key, wire); err == nil || !strings.Contains(err.Error(), "match the order") {
		t.Fatalf("different order key: %v", err)
	}
}

func TestPoPClientUncertainNewOrder(t *testing.T) {
	_, _, wire := poPClientRequest(t)
	key, err := newACMEAccountKey("ES256")
	if err != nil {
		t.Fatal(err)
	}
	const nonce = "https://ca.example/nonce"
	for _, strict := range []bool{false, true} {
		for _, sample := range []struct{ location, want string }{
			{"/order/7", "https://ca.example/order/7"},
			{"https://other.example/order/7", ""},
		} {
			posts := 0
			client := &ACMEClient{
				Key: key, strictResources: strict,
				kid: "https://ca.example/account/1", dirLoc: "https://ca.example/directory",
				dir: &acmeAPI.Directory{NewNonce: nonce, NewOrder: "https://ca.example/new-order", Meta: &acmeAPI.Meta{PopSupported: true}},
				client: &http.Client{Transport: clientTransportFunc(func(r *http.Request) (*http.Response, error) {
					if r.URL.String() == nonce {
						return &http.Response{Request: r, StatusCode: http.StatusNoContent, Header: http.Header{"Replay-Nonce": {"dGVzdA"}}, Body: http.NoBody}, nil
					}
					posts++
					return &http.Response{
						Request: r, StatusCode: http.StatusCreated,
						Header: http.Header{"Content-Type": {"application/json"}, "Location": {sample.location}},
						Body:   io.NopCloser(strings.NewReader("{")),
					}, nil
				})},
			}
			_, err := client.NewOrder(wire)
			var uncertain *ACMEOrderCreationUncertainError
			if !errors.As(err, &uncertain) || uncertain.OrderURL != sample.want || posts != 1 {
				t.Fatalf("strict=%v, uncertain Location mismatch after %d posts: %v", strict, posts, err)
			}
			posts = 0
			_, err = client.NewTrackedOrderContext(t.Context(), []byte(`{"identifiers":[{"type":"dns","value":"example.test"}]}`))
			if !errors.As(err, &uncertain) || uncertain.OrderURL != sample.want || posts != 1 || client.strictResources != strict {
				t.Fatalf("strict=%v, tracked CSR order not recoverable after %d posts: %v", strict, posts, err)
			}
		}
	}
}

func TestPoPClientRejectsLegacyDialectAndUncertainResponse(t *testing.T) {
	client := &ACMEClient{dir: &acmeAPI.Directory{Meta: &acmeAPI.Meta{PopSupported: true}}}
	for _, extra := range []string{`"pop":true`, `"PoPKey":"AQ"`, `"popKey":null`, `"popKey":"AQ","popKey":""`, `"kemMethod":"cmp"`} {
		raw := []byte(`{"identifiers":[{"type":"dns","value":"example.test"}],` + extra + `}`)
		if _, err := client.checkPoPNewOrder(raw); err == nil {
			t.Fatal("legacy or ambiguous order transmitted")
		}
	}
	for _, tc := range []struct {
		status int
		data   string
	}{
		{http.StatusOK, `{"status":"pending"}`},
		{http.StatusCreated, `{"status":"pending","status":"ready"}`},
		{http.StatusCreated, `{"popKey":"AQ","popKey":"Ag"}`},
		{http.StatusCreated, `{}{}`},
	} {
		res := &http.Response{StatusCode: tc.status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(tc.data))}
		if err := readPoPOrderResponse(res, http.StatusCreated, &acme.Order{}); err == nil {
			t.Fatal("ambiguous order response accepted")
		}
		res.Body.Close()
	}
}
