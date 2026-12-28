// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestRoutedRevocationJSON(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		t.Skip("requires the real CLI binary")
	}
	for _, mode := range []string{"present", "absent", "unconfirmed", "not-requested", "lost-response", "mtls", "automatic-token"} {
		t.Run(mode, func(t *testing.T) {
			publish := mode != "absent"
			f := newRevocationProfileFixture(t, "", false, revocationFixtureOptions{
				Publish:      publish,
				RedirectCRL:  mode == "unconfirmed",
				LoseResponse: mode == "lost-response",
			})
			key := transitionKey(t, false)
			leaf := f.client.issueWithKey(t, mode+".example", key, uuid.Nil, http.StatusCreated)
			chain := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.cert.Raw}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.issuer.Raw})...)
			path := filepath.Join(t.TempDir(), "target.pem")
			require.NoError(t, os.WriteFile(path, chain, 0600))
			args := []string{"ca", "revoke", "--json", "--ca-url=" + f.client.base, "--root=" + f.root, "--issuance-id=" + leaf.id.String()}
			if mode != "not-requested" {
				args = append(args, "--check-crl", "--ca-root="+f.holderRoot, "--target-chain="+path, "--crl-url="+leaf.cert.CRLDistributionPoints[0])
			}
			var token string
			switch mode {
			case "mtls":
				private := filepath.Join(t.TempDir(), "holder.key")
				_, err := pemutil.Serialize(key, pemutil.ToFile(private, 0600))
				require.NoError(t, err)
				args = append(args, "--cert="+path, "--key="+private)
			case "automatic-token":
				args = append(args, "--provisioner=witness", "--provisioner-password-file="+f.password, leaf.cert.SerialNumber.String())
			default:
				token = f.token(t, leaf.id.String())
				args = append(args, "--token="+token, leaf.cert.SerialNumber.String())
			}
			ctx, cancel := context.WithTimeout(t.Context(), 300*time.Second)
			defer cancel()
			command := exec.CommandContext(ctx, binary, args...)
			var stderr bytes.Buffer
			command.Stderr = &stderr
			before, gets := f.posts.Load(), f.crlGets.Load()
			output, err := command.Output()
			require.NoError(t, ctx.Err())
			require.Equal(t, before+1, f.posts.Load())
			if token != "" {
				require.False(t, bytes.Contains(output, []byte(token)), "credential leaked to stdout")
				require.False(t, bytes.Contains(stderr.Bytes(), []byte(token)), "credential leaked to stderr")
			}
			_, recordedErr := f.store.Revocation(leaf.id)
			require.NoError(t, recordedErr)
			if mode == "lost-response" {
				require.Error(t, err)
				require.Empty(t, output, "unconfirmed recording emitted a success receipt")
				require.Equal(t, gets, f.crlGets.Load())
				return
			}
			var result struct {
				Status          string                 `json:"status"`
				Serial          string                 `json:"serial"`
				IssuanceID      string                 `json:"issuanceId"`
				ServerPublished *bool                  `json:"serverPublished"`
				CRLCheck        string                 `json:"crlCheck"`
				CRL             *composite.Publication `json:"crl"`
				IssuerSHA256    string                 `json:"issuerSHA256"`
			}
			require.NoError(t, json.Unmarshal(output, &result), "stdout must contain exactly one JSON object")
			require.Equal(t, "recorded", result.Status)
			require.Equal(t, leaf.cert.SerialNumber.String(), result.Serial)
			require.Equal(t, leaf.id.String(), result.IssuanceID)
			require.NotNil(t, result.ServerPublished)
			require.Equal(t, publish, *result.ServerPublished)
			switch mode {
			case "absent", "unconfirmed":
				require.Error(t, err)
				require.Equal(t, mode, result.CRLCheck)
				require.Contains(t, stderr.String(), "do not resubmit")
				if mode == "unconfirmed" {
					require.Contains(t, stderr.String(), "HTTP 302")
					require.Nil(t, result.CRL)
					require.Empty(t, result.IssuerSHA256)
				}
			case "not-requested":
				require.NoError(t, err)
				require.Equal(t, "not_requested", result.CRLCheck)
				require.Nil(t, result.CRL)
				require.Equal(t, gets, f.crlGets.Load())
			default:
				require.NoError(t, err)
				require.Equal(t, "present", result.CRLCheck)
			}
			if mode != "not-requested" {
				require.Equal(t, gets+1, f.crlGets.Load())
			}
			if result.CRL != nil {
				require.Equal(t, mode != "absent", result.CRL.Present)
				require.Equal(t, leaf.cert.CRLDistributionPoints[0], result.CRL.DistributionPoint)
				require.Equal(t, publicationTarget(t, f, leaf).IssuerSHA256(), result.IssuerSHA256)
			}
		})
	}
}
