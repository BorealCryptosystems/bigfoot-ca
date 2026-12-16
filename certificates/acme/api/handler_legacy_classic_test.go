package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
)

type testCompositeCA struct {
	*mockCA
	selected bool
}

func (ca *testCompositeCA) CompositeX509Profile() (string, bool) {
	if ca.selected {
		return "id-MLDSA44-Ed25519-SHA512", true
	}
	return "", false
}

func (*testCompositeCA) SignCompositeWithContext(
	context.Context,
	casapi.X509Request,
	provisioner.SignOptions,
	...provisioner.SignOption,
) ([]casapi.X509Certificate, error) {
	panic("composite signing is not part of this middleware test")
}

func TestDeprecatedHandlerKeepsCustomClassicOnly(t *testing.T) {
	const validJWS = `{"payload":"","protected":"eyJhbGciOiJFUzI1NiJ9","signature":"AA"}`
	for _, scenario := range []struct {
		name string
		ca   acme.CertificateAuthority
	}{
		{name: "custom classical", ca: &mockCA{}},
		{name: "custom composite interface inactive", ca: &testCompositeCA{mockCA: &mockCA{}}},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			ctx := handlerAuthorityContext(context.Background(), scenario.ca)
			request := httptest.NewRequest(http.MethodPost, "/acme/acme/new-account", strings.NewReader(validJWS))
			response := httptest.NewRecorder()
			called := false
			parseJWS(func(http.ResponseWriter, *http.Request) {
				called = true
			})(response, request.WithContext(ctx))
			if !called || response.Code != http.StatusOK {
				t.Fatalf("custom classical path: called=%t status=%d body=%s",
					called, response.Code, response.Body.String())
			}
		})
	}

	ctx := handlerAuthorityContext(context.Background(), &testCompositeCA{
		mockCA:   &mockCA{},
		selected: true,
	})
	body := &trackedBody{}
	request := httptest.NewRequest(http.MethodPost, "/acme/acme/new-account", nil)
	request.Body = body
	response := httptest.NewRecorder()
	called := false
	parseJWS(func(http.ResponseWriter, *http.Request) {
		called = true
	})(response, request.WithContext(ctx))
	if response.Code != http.StatusInternalServerError || body.read || called {
		t.Fatalf("custom composite CA bypassed the configured authority: status=%d read=%t called=%t",
			response.Code, body.read, called)
	}
}

func TestDeprecatedHandlerRejectsTypedNilAuthorityBeforeReading(t *testing.T) {
	var typedNil *authority.Authority
	ctx := handlerAuthorityContext(context.Background(), typedNil)
	body := &trackedBody{}
	request := httptest.NewRequest(http.MethodPost, "/acme/acme/new-account", nil)
	request.Body = body
	response := httptest.NewRecorder()
	called := false
	parseJWS(func(http.ResponseWriter, *http.Request) {
		called = true
	})(response, request.WithContext(ctx))
	if response.Code != http.StatusInternalServerError || body.read || called {
		t.Fatalf("typed nil authority: status=%d read=%t called=%t",
			response.Code, body.read, called)
	}
}
