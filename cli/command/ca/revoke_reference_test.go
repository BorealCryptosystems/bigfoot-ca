// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"encoding/json"
	"flag"
	"io"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/urfave/cli"
)

func revokeReferenceContext(t *testing.T, args ...string) (*cli.Context, *bytes.Buffer) {
	t.Helper()
	set := flag.NewFlagSet("revoke", flag.ContinueOnError)
	for _, f := range revokeCertificateCommand().Flags {
		f.Apply(set)
	}
	require.NoError(t, set.Parse(args))
	var output bytes.Buffer
	app := cli.NewApp()
	app.Writer = &output
	return cli.NewContext(app, set, nil), &output
}

func TestRevocationReferenceFlags(t *testing.T) {
	id := "d7a6fa32-b2f4-4408-923c-e901d8123a94"
	for _, args := range [][]string{
		{"--issuance-id="}, {"--issuance-id=" + uuid.Nil.String()},
		{"--issuance-id=" + strings.ToUpper(id)},
		{"--issuance-id=" + id, "--issuance-id=" + id},
		{"--issuance-id=" + id, "--offline"},
		{"--issuance-id=" + id, "--acme="},
		{"--issuance-id=" + id, "--acme-account-file=account.json"},
		{"--issuance-id=" + id, "--acme-account-password-file=password"},
	} {
		ctx, _ := revokeReferenceContext(t, args...)
		_, err := revokeIssuanceReference(ctx)
		require.Error(t, err)
	}
	ctx, _ := revokeReferenceContext(t, "--issuance-id="+id)
	actual, err := revokeIssuanceReference(ctx)
	require.NoError(t, err)
	require.Equal(t, id, actual)
}

func TestRevocationReferenceOutput(t *testing.T) {
	id := uuid.NewString()
	published := false
	for _, response := range []*api.RevokeResponse{
		{Status: "ok"},
		{Status: "ok", IssuanceID: id},
		{Status: "ok", Published: &published},
		{Status: "ok", IssuanceID: uuid.NewString(), Published: &published},
		{Status: "ok", IssuanceID: "\x1b[31m", Published: &published},
	} {
		ctx, out := revokeReferenceContext(t, "--issuance-id="+id)
		require.Error(t, reportRevocationResponse(ctx, "123", response, nil))
		require.Empty(t, out.String())
	}
	ctx, out := revokeReferenceContext(t, "--issuance-id="+id)
	response := &api.RevokeResponse{Status: "ok", IssuanceID: id, Published: &published}
	require.NoError(t, reportRevocationResponse(ctx, "123", response, nil))
	require.Contains(t, out.String(), "Issuance "+id)
	require.Contains(t, out.String(), "Server reports CRL publication: false")
	require.Contains(t, out.String(), "CRL publication: unknown")
	ctx.App.Writer = issuerBrokenOutput{}
	err := reportRevocationResponse(ctx, "123", response, nil)
	require.ErrorContains(t, err, "recorded but reference output failed")
	// A lost display does not authorize another POST.
	require.ErrorContains(t, err, "do not resubmit")
	ctx.App.Writer = io.Discard
	require.NoError(t, reportRevocationResponse(ctx, "123", response, nil))
}

func TestRevocationJSON(t *testing.T) {
	for _, state := range []string{"legacy", "false", "true"} {
		t.Run(state, func(t *testing.T) {
			response := &api.RevokeResponse{Status: "ok"}
			args := []string{"--json"}
			if state != "legacy" {
				published := state == "true"
				response.IssuanceID, response.Published = uuid.NewString(), &published
				args = append(args, "--issuance-id="+response.IssuanceID)
			}
			ctx, out := revokeReferenceContext(t, args...)
			require.NoError(t, reportRevocationResponse(ctx, "123", response, nil))
			var result map[string]any
			require.NoError(t, json.Unmarshal(out.Bytes(), &result))
			require.Equal(t, "recorded", result["status"])
			require.Equal(t, "123", result["serial"])
			require.Equal(t, "not_requested", result["crlCheck"])
			require.Contains(t, result, "serverPublished")
			if response.Published == nil {
				require.Nil(t, result["serverPublished"])
				require.NotContains(t, result, "issuanceId")
			} else {
				require.Equal(t, *response.Published, result["serverPublished"])
				require.Equal(t, response.IssuanceID, result["issuanceId"])
			}
			require.NotContains(t, result, "crl")
			require.NotContains(t, result, "issuerSHA256")
		})
	}
	ctx, out := revokeReferenceContext(t, "--json", "--issuance-id="+uuid.NewString())
	require.Error(t, reportRevocationResponse(ctx, "123", &api.RevokeResponse{Status: "ok"}, nil))
	require.Empty(t, out.Bytes())
	ctx, _ = revokeReferenceContext(t, "--json")
	r, w := io.Pipe()
	require.NoError(t, r.Close())
	defer w.Close()
	ctx.App.Writer = w
	err := reportRevocationResponse(ctx, "123", &api.RevokeResponse{Status: "ok"}, nil)
	require.ErrorIs(t, err, io.ErrClosedPipe)
	require.ErrorContains(t, err, "do not resubmit")
}
