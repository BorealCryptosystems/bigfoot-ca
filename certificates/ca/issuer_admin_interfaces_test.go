// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/stretchr/testify/require"
)

// The existing server recipe runs independently for HTTP, SDK and the actual
// CLI. This adapter changes only the caller, never the real service or store.
func (c issuerAPIClient) callInterface(t *testing.T, method, target string, body any, want int) []byte {
	t.Helper()
	u, err := url.Parse(target)
	require.NoError(t, err)
	query := u.Query()
	var selection IssuerRevisionRequest
	var incident KeyCompromiseRequest
	var input []byte
	if body != nil {
		input, err = json.Marshal(body)
		require.NoError(t, err)
	}
	operation := ""
	switch {
	case u.Path == "/issuer-revisions/current":
		operation = "current"
	case u.Path == "/issuer-revisions/validate":
		operation = "validate"
	case u.Path == "/issuer-revisions/activate":
		operation = "activate"
	case u.Path == "/key-compromises":
		operation = "compromise"
	case strings.HasPrefix(u.Path, "/key-impacts/"):
		operation = "impacts"
	case strings.HasPrefix(u.Path, "/issuances/"):
		operation = "status"
	default:
		t.Fatalf("unmapped administration route %s %s", method, u.Path)
	}
	if operation == "validate" || operation == "activate" {
		require.NoError(t, json.Unmarshal(input, &selection))
	}
	if operation == "compromise" {
		require.NoError(t, json.Unmarshal(input, &incident))
	}
	id := ""
	if operation == "impacts" || operation == "status" {
		id = strings.Split(u.Path, "/")[2]
	}
	lost := c.loss != nil && want == 200 && (operation == "activate" || operation == "compromise")
	if lost {
		c.loss.status.Store(0)
		c.loss.armed.Store(true)
	}
	if c.binary != "" {
		out := c.callCLI(t, operation, id, query, input, want, lost)
		if lost {
			require.EqualValues(t, 200, c.loss.status.Load(), "real server did not complete mutation")
		}
		return out
	}
	previousRetry := c.credentials.retryFunc
	c.credentials.retryFunc = func(int) bool { t.Error("administration request attempted retry"); return false }
	defer func() { c.credentials.retryFunc = previousRetry }()
	var result any
	switch operation {
	case "current":
		result, err = c.credentials.GetIssuerRevisionWithContext(t.Context(), query.Get("generation"))
	case "validate":
		result, err = c.credentials.ValidateIssuerRevisionWithContext(t.Context(), selection)
	case "activate":
		result, err = c.credentials.ActivateIssuerRevisionWithContext(t.Context(), selection)
	case "compromise":
		result, err = c.credentials.DeclareKeyCompromiseWithContext(t.Context(), incident)
	case "impacts":
		result, err = c.credentials.GetKeyImpactsWithContext(t.Context(), id, query.Get("issuanceId"), query.Get("cursor"))
	case "status":
		result, err = c.credentials.GetIssuanceStatusWithContext(t.Context(), id)
	}
	if lost {
		var unknown *IssuerAdminOutcomeUnknownError
		require.ErrorAs(t, err, &unknown)
		require.EqualValues(t, 200, c.loss.status.Load(), "real server did not complete mutation")
		require.Contains(t, err.Error(), "Do not resubmit")
		return nil
	}
	if want != 200 {
		var refused *IssuerAdminError
		require.ErrorAs(t, err, &refused, operation)
		require.Equal(t, want, refused.StatusCode(), "%s: %v", operation, err)
		return nil
	}
	require.NoError(t, err, operation)
	encoded, err := json.Marshal(result)
	require.NoError(t, err)
	return encoded
}

func (c issuerAPIClient) callCLI(t *testing.T, operation, id string, query url.Values, input []byte, want int, lost bool) []byte {
	t.Helper()
	dir := t.TempDir()
	root, err := filepath.Abs(c.root)
	require.NoError(t, err)
	certPath, keyPath, passwordPath := filepath.Join(dir, "admin.pem"), filepath.Join(dir, "admin.key"), filepath.Join(dir, "password")
	var chain []byte
	var key any
	var globalFlags []string
	if c.credentials.slhAdminProof {
		transport, ok := c.credentials.client.Client.Transport.(*slhAdminProofTransport)
		require.True(t, ok)
		proof := transport.input
		presented := proof.PresentedDER
		if len(presented) == 0 {
			presented = [][]byte{proof.AuthenticationLeafDER}
			globalFlags = append(globalFlags, "--slh-proof-reference-only")
		}
		for _, der := range presented {
			chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
		}
		key = proof.Signer
		globalFlags = append(globalFlags, "--authority-id="+proof.AuthorityID, "--provisioner-id="+proof.Issuer)
	} else {
		for _, encoded := range c.credentials.x5cCertStrs {
			der, err := base64.StdEncoding.DecodeString(encoded)
			require.NoError(t, err)
			chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
		}
		key = c.credentials.x5cJWK.Key
	}
	require.NoError(t, os.WriteFile(certPath, chain, 0600))
	secret := []byte(rand.Text())
	defer clear(secret)
	require.NoError(t, os.WriteFile(passwordPath, secret, 0600))
	_, err = pemutil.Serialize(key, pemutil.WithPKCS8(true), pemutil.WithPassword(secret), pemutil.ToFile(keyPath, 0600))
	require.NoError(t, err)
	args := []string{"ca", "admin", "issuer", operation, "--ca-url=" + c.base, "--root=" + root,
		"--admin-cert=" + certPath, "--admin-key=" + keyPath, "--admin-password-file=" + passwordPath}
	args = append(globalFlags, args...)
	var fields map[string]json.RawMessage
	if len(input) != 0 {
		require.NoError(t, json.Unmarshal(input, &fields))
	}
	names := map[string]string{"expectedRevision": "expected-revision", "issuanceId": "issuance-id", "keySHA256": "key-sha256", "componentSHA256": "component-sha256", "keyVersion": "key-version"}
	keys := make([]string, 0, len(fields))
	for key := range fields {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		name := key
		if alias := names[key]; alias != "" {
			name = alias
		}
		value := string(fields[key])
		if strings.HasPrefix(value, `"`) {
			require.NoError(t, json.Unmarshal(fields[key], &value))
		}
		args = append(args, "--"+name+"="+value)
	}
	if operation == "impacts" {
		args = append(args, "--id="+id, "--issuance-id="+query.Get("issuanceId"))
	}
	if operation == "status" {
		args = append(args, "--issuance-id="+id)
	}
	for _, name := range []string{"generation", "cursor"} {
		if query.Get(name) != "" {
			args = append(args, "--"+name+"="+query.Get(name))
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, c.binary, args...)
	command.Dir = dir
	command.Env = append(os.Environ(), "BIGFOOTPATH="+filepath.Join(dir, "bigfoot"), "STEPPATH="+filepath.Join(dir, "step"))
	var stdout, stderr bytes.Buffer
	command.Stdout, command.Stderr = &stdout, &stderr
	err = command.Run()
	require.False(t, bytes.Contains(stdout.Bytes(), secret) || bytes.Contains(stderr.Bytes(), secret), "credential leaked")
	if lost {
		var exited *exec.ExitError
		require.ErrorAs(t, err, &exited)
		require.Equal(t, 4, exited.ExitCode())
		require.Contains(t, stderr.String(), "outcome=unknown")
		require.Contains(t, stderr.String(), "Do not resubmit")
		require.Empty(t, stdout.String())
		return nil
	}
	if want != 200 {
		var exited *exec.ExitError
		require.ErrorAs(t, err, &exited, "%s", stderr.Bytes())
		require.Equal(t, 2, exited.ExitCode(), "%s", stderr.Bytes())
		require.Empty(t, stdout.String())
		return nil
	}
	require.NoError(t, err, "%s", stderr.Bytes())
	require.True(t, json.Valid(stdout.Bytes()), fmt.Sprintf("non-JSON %s response: %s", operation, stdout.Bytes()))
	return stdout.Bytes()
}

type issuerResponseLoss struct {
	armed  atomic.Bool
	status atomic.Int64
}

// Suppress transmission only. The real handler executes and records its real
// status before the HTTP server aborts the connection. No business result is
// synthesized; the recipe then observes the applied state via separate GETs.
type issuerDiscardResponse struct {
	http.ResponseWriter
	status int
}

func (w *issuerDiscardResponse) WriteHeader(status int) { w.status = status }
func (w *issuerDiscardResponse) Write(data []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return len(data), nil
}
