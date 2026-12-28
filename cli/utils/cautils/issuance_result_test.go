// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package cautils

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestIssuanceResult(t *testing.T) {
	id := uuid.NewString()
	response := &api.SignResponse{IssuanceID: id}
	var output bytes.Buffer
	require.NoError(t, ReportIssuanceResult(&output, response, nil))
	require.Equal(t, "Issuance "+id+".\n", output.String())
	output.Reset()
	err := ReportIssuanceResult(&output, response, context.Canceled)
	require.Empty(t, output.Bytes())
	require.ErrorIs(t, err, context.Canceled)
	require.ErrorContains(t, err, id)
	require.ErrorContains(t, err, "do not resubmit")
	var message interface{ Message() string }
	require.ErrorAs(t, err, &message)
	require.Contains(t, message.Message(), id)
	for _, bad := range []string{uuid.Nil.String(), strings.ToUpper(id), "\x1b[31mforeign-reference\n"} {
		err = ReportIssuanceResult(&output, &api.SignResponse{IssuanceID: bad}, nil)
		require.ErrorContains(t, err, "invalid issuance reference")
		require.NotContains(t, err.Error(), bad)
		require.Empty(t, output.Bytes())
	}
	require.Error(t, ReportIssuanceResult(&output, nil, nil))
	require.Same(t, context.Canceled, ReportIssuanceResult(&output, nil, context.Canceled))
	require.NoError(t, ReportIssuanceResult(&output, &api.SignResponse{}, nil))
	require.Empty(t, output.Bytes())
	require.ErrorIs(t, ReportIssuanceResult(&output, &api.SignResponse{}, context.Canceled), context.Canceled)
	r, w := io.Pipe()
	require.NoError(t, r.Close())
	defer w.Close()
	err = ReportIssuanceResult(w, response, nil)
	require.ErrorIs(t, err, io.ErrClosedPipe)
	require.ErrorContains(t, err, id)
	require.ErrorContains(t, err, "do not resubmit")
	require.False(t, errors.Is(err, context.Canceled))
	err = ReportIssuanceResult(nil, response, nil)
	require.ErrorContains(t, err, "output unavailable")
	require.ErrorContains(t, err, id)
}
