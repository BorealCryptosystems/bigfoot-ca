package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
)

type compositeLifecycleLimitAuthority struct {
	*mockAuthority
	lifecycleLimit int64
	requestLimit   int64
	calls          int
}

func (*compositeLifecycleLimitAuthority) CompositeX509Profile() (string, bool) {
	return "id-MLDSA44-Ed25519-SHA512", true
}

func (a *compositeLifecycleLimitAuthority) MaxCompositeRequestBytes() int64 {
	return a.requestLimit
}

func (a *compositeLifecycleLimitAuthority) MaxCompositeLifecycleBytes() int64 {
	return a.lifecycleLimit
}

func (a *compositeLifecycleLimitAuthority) RenewCompositeWithToken(
	_ context.Context, _ string, _ *casapi.X509Request,
) ([]casapi.X509Certificate, error) {
	a.calls++
	return nil, errs.Unauthorized("invalid test proof")
}

func TestCompositeLifecycleHTTPBodyBounds(t *testing.T) {
	authority := &compositeLifecycleLimitAuthority{
		mockAuthority:  &mockAuthority{},
		lifecycleLimit: 256,
		requestLimit:   64,
	}
	mockMustAuthority(t, authority)
	for _, item := range []struct {
		name   string
		body   string
		header string
		calls  int
		status int
	}{
		{
			name:  "body at limit",
			body:  `{"token":"` + strings.Repeat("x", 244) + `"}`,
			calls: 1, status: http.StatusUnauthorized,
		},
		{
			name:  "body over limit",
			body:  `{"token":"` + strings.Repeat("x", 244) + `"} `,
			calls: 0, status: http.StatusBadRequest,
		},
		{
			name: "header at request limit",
			body: "{}" + strings.Repeat(" ", 62), header: "Bearer x",
			calls: 1, status: http.StatusUnauthorized,
		},
		{
			name: "header over request limit",
			body: "{}" + strings.Repeat(" ", 63), header: "Bearer x",
			calls: 0, status: http.StatusBadRequest,
		},
		{
			name: "two token locations",
			body: `{"token":"x"}`, header: "Bearer x",
			calls: 0, status: http.StatusBadRequest,
		},
	} {
		t.Run(item.name, func(t *testing.T) {
			before := authority.calls
			request := httptest.NewRequest(http.MethodPost, "/renew", strings.NewReader(item.body))
			if item.header != "" {
				request.Header.Set("Authorization", item.header)
			}
			response := httptest.NewRecorder()
			if !renewCompositeIfSelected(response, request, false) {
				t.Fatal("composite renewal route was not selected")
			}
			if response.Code != item.status || authority.calls-before != item.calls {
				t.Fatalf("status=%d calls=%d, want status=%d calls=%d",
					response.Code, authority.calls-before, item.status, item.calls)
			}
		})
	}
}
