// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestRevocationResponseBinding(t *testing.T) {
	id := "d7a6fa32-b2f4-4408-923c-e901d8123a94"
	for _, body := range []string{
		`{"status":"ok"}`,
		`{"status":"ok","issuanceId":"` + id + `","published":false}`,
		`{"status":"ok","issuanceId":"` + id + `","published":true}`,
	} {
		result, err := readRevocationResponse(io.NopCloser(strings.NewReader(body)), "")
		require.NoError(t, err)
		if strings.Contains(body, "published") {
			require.Equal(t, id, result.IssuanceID)
			require.NotNil(t, result.Published)
			_, err = readRevocationResponse(io.NopCloser(strings.NewReader(body)), id)
			require.NoError(t, err)
		} else {
			require.Empty(t, result.IssuanceID)
			require.Nil(t, result.Published)
		}
		_, err = readRevocationResponse(io.NopCloser(strings.NewReader(body)), uuid.NewString())
		require.Error(t, err)
	}
	for _, body := range []string{
		`null`, `{}`, `{"status":"no"}`, `{"status":"ok","other":true}`,
		`{"status":"ok","Status":"ok"}`, `{"status":"ok","status":"ok"}`,
		`{"status":"ok"} {}`, `{"status":"ok","published":false}`,
		`{"status":"ok","published":null}`,
		`{"status":"ok","issuanceId":"` + id + `"}`,
		`{"status":"ok","issuanceId":"` + id + `","published":null}`,
		`{"status":"ok","issuanceId":"` + id + `","published":"false"}`,
		`{"status":"ok","issuanceId":"` + strings.ToUpper(id) + `","published":false}`,
		`{"status":"ok","issuanceId":"` + uuid.Nil.String() + `","published":false}`,
		`{"status":"ok","issuanceId":"\u001b[31m","published":false}`,
	} {
		result, err := readRevocationResponse(io.NopCloser(strings.NewReader(body)), "")
		require.Error(t, err, body)
		require.Nil(t, result)
		require.Contains(t, err.Error(), "do not resubmit")
		require.NotContains(t, err.Error(), "\x1b")
	}
}

func TestRevocationRequestReference(t *testing.T) {
	client := &Client{}
	for _, request := range []*api.RevokeRequest{
		nil, {IssuanceID: "not-an-id"}, {IssuanceID: uuid.Nil.String()},
		{IssuanceID: strings.ToUpper("d7a6fa32-b2f4-4408-923c-e901d8123a94")},
	} {
		result, err := client.RevokeWithContext(t.Context(), request, nil)
		require.Error(t, err)
		require.Nil(t, result)
	}
}

func TestEmptyCAErrorStatus(t *testing.T) {
	for _, code := range []int{400, 401, 403, 404, 409, 429, 503} {
		err := decodeCAError(&http.Response{StatusCode: code, Header: http.Header{"X-Request-Id": {"public-request"}}}, []byte(" \n"))
		var status *errs.Error
		require.ErrorAs(t, err, &status)
		require.Equal(t, code, status.StatusCode())
		require.Equal(t, "public-request", status.RequestID)
		require.Contains(t, status.Message(), http.StatusText(code))
		var issuance *IssuanceError
		require.False(t, errors.As(err, &issuance))
	}
}
