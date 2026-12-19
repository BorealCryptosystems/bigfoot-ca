package ca

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmeAPI "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/api"
)

func TestRotateAccountKeyRejectsForeignEndpointBeforeNetwork(t *testing.T) {
	oldKey, err := newACMEAccountKey("ES256")
	if err != nil {
		t.Fatal(err)
	}
	newKey, err := newACMEAccountKey("ES256")
	if err != nil {
		t.Fatal(err)
	}
	var requests atomic.Int32
	client := &ACMEClient{
		Key: oldKey,
		kid: "https://ca.example.test/acme/account/1",
		dir: &acmeAPI.Directory{
			NewAccount: "https://ca.example.test/acme/new-account",
			KeyChange:  "https://other.example.test/acme/key-change",
		},
		client: &http.Client{
			Transport: clientTransportFunc(func(*http.Request) (*http.Response, error) {
				requests.Add(1)
				return nil, io.EOF
			}),
		},
	}
	if err := client.RotateAccountKeyWithKey(newKey); err == nil {
		t.Fatal("foreign key-change endpoint was accepted")
	}
	if requests.Load() != 0 {
		t.Fatal("foreign key-change endpoint caused a network request")
	}
}

func TestRotateAccountKeyUsesOnlyApprovedAdditionalOrigin(t *testing.T) {
	oldKey, err := newACMEAccountKey("ES256")
	if err != nil {
		t.Fatal(err)
	}
	newKey, err := newACMEAccountKey("ES256")
	if err != nil {
		t.Fatal(err)
	}
	const keyChange = "https://secondary.example.test/acme/key-change?site=%2F"
	const accountURL = "https://ca.example.test/acme/account/1"
	requests := 0
	client := &ACMEClient{
		Key:             oldKey,
		kid:             accountURL,
		dirLoc:          "https://ca.example.test/acme/directory",
		strictResources: true,
		dir: &acmeAPI.Directory{
			NewAccount: "https://ca.example.test/acme/new-account",
			NewNonce:   "https://ca.example.test/acme/new-nonce",
			KeyChange:  keyChange,
		},
		client: &http.Client{Transport: clientTransportFunc(func(request *http.Request) (*http.Response, error) {
			requests++
			if request.Method == http.MethodGet {
				return &http.Response{
					StatusCode: http.StatusNoContent,
					Header:     http.Header{"Replay-Nonce": {"dGVzdA"}},
					Body:       io.NopCloser(strings.NewReader("")),
					Request:    request,
				}, nil
			}
			if request.URL.String() != keyChange {
				t.Errorf("key-change URL was rewritten: %q", request.URL.String())
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Location": {accountURL}},
				Body:       io.NopCloser(strings.NewReader("")),
				Request:    request,
			}, nil
		})},
	}
	if err := client.RotateAccountKeyWithKey(newKey); err == nil || requests != 0 {
		t.Fatalf("unapproved key-change reached network: err=%v, requests=%d", err, requests)
	}
	client.allowedOrigins = []string{"https://secondary.example.test"}
	if err := client.RotateAccountKeyWithKeyContext(context.Background(), newKey); err != nil ||
		requests != 2 || client.Key != newKey {
		t.Fatalf("approved key-change failed: err=%v, requests=%d", err, requests)
	}
}

func TestRotateAccountKeyWithKeyContextRejectsCancellationBeforeNetwork(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var requests atomic.Int32
	client := &ACMEClient{client: &http.Client{Transport: clientTransportFunc(
		func(*http.Request) (*http.Response, error) {
			requests.Add(1)
			return nil, io.EOF
		},
	)}}
	if err := client.RotateAccountKeyWithKeyContext(ctx, nil); !errors.Is(err, context.Canceled) ||
		requests.Load() != 0 {
		t.Fatalf("canceled rollover reached network: err=%v, requests=%d", err, requests.Load())
	}
}

func TestRotateAccountKeyWithKeyContextKeepsOldKeyAfterInterruptedPost(t *testing.T) {
	oldKey, err := newACMEAccountKey("ES256")
	if err != nil {
		t.Fatal(err)
	}
	newKey, err := newACMEAccountKey("ES256")
	if err != nil {
		t.Fatal(err)
	}
	const origin = "https://ca.example.test"
	var posts atomic.Int32
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client := &ACMEClient{
		Key: oldKey, kid: origin + "/acme/account/1", dirLoc: origin + "/acme/directory",
		strictResources: true,
		dir: &acmeAPI.Directory{
			NewAccount: origin + "/acme/new-account",
			NewNonce:   origin + "/acme/new-nonce",
			KeyChange:  origin + "/acme/key-change",
		},
		client: &http.Client{Transport: clientTransportFunc(func(request *http.Request) (*http.Response, error) {
			if request.Method == http.MethodGet {
				return &http.Response{
					StatusCode: http.StatusNoContent,
					Header:     http.Header{"Replay-Nonce": {"dGVzdA"}},
					Body:       io.NopCloser(strings.NewReader("")), Request: request,
				}, nil
			}
			posts.Add(1)
			cancel()
			<-request.Context().Done()
			return nil, request.Context().Err()
		})},
	}
	err = client.RotateAccountKeyWithKeyContext(ctx, newKey)
	var uncertain *ACMEMutationOutcomeUncertainError
	if !errors.As(err, &uncertain) || posts.Load() != 1 || client.Key != oldKey {
		t.Fatalf("interrupted rollover selected a key: err=%v, posts=%d", err, posts.Load())
	}
}

func TestRevokeMTCCertificatePreservesACMEProblemType(t *testing.T) {
	key, err := newACMEAccountKey("ES256")
	if err != nil {
		t.Fatal(err)
	}
	const origin = "https://ca.example.test"
	var posts atomic.Int32
	client := &ACMEClient{
		Key:    key,
		kid:    origin + "/acme/account/1",
		dirLoc: origin + "/acme/directory",
		dir: &acmeAPI.Directory{
			NewAccount: origin + "/acme/new-account",
			NewNonce:   origin + "/acme/new-nonce",
			RevokeCert: origin + "/acme/revoke-cert",
		},
		client: &http.Client{
			Transport: clientTransportFunc(func(request *http.Request) (*http.Response, error) {
				if request.Method == http.MethodGet &&
					request.URL.String() == origin+"/acme/new-nonce" {
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     http.Header{"Replay-Nonce": {"nonce"}},
						Body:       io.NopCloser(strings.NewReader("")),
						Request:    request,
					}, nil
				}
				posts.Add(1)
				return &http.Response{
					StatusCode: http.StatusBadRequest,
					Body: io.NopCloser(strings.NewReader(
						`{"type":"urn:ietf:params:acme:error:alreadyRevoked","detail":"revoked"}`)),
					Request: request,
				}, nil
			}),
		},
	}
	err = client.RevokeMTCCertificate([]byte{0x30, 0x00}, nil)
	var problem *acme.Error
	if !errors.As(err, &problem) ||
		problem.Type != "urn:ietf:params:acme:error:alreadyRevoked" {
		t.Fatalf("revocation problem type = %v", err)
	}
	if posts.Load() != 1 {
		t.Fatalf("revocation requests = %d", posts.Load())
	}
}
