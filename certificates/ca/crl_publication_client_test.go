// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func publicationTarget(t *testing.T, f revocationClientFixture, leaf observedLeaf) *composite.RevocationTarget {
	t.Helper()
	root, err := pemutil.ReadCertificate(f.holderRoot)
	require.NoError(t, err)
	target, err := composite.VerifyRevocationTarget([]*x509.Certificate{leaf.cert, leaf.issuer}, []*x509.Certificate{root}, time.Now())
	require.NoError(t, err)
	return target
}

func TestQualifiedCRLPublication(t *testing.T) {
	for _, tlsPublication := range []bool{false, true} {
		f := newRevocationProfileFixture(t, "", false, revocationFixtureOptions{Publish: true, PublicationTLS: tlsPublication})
		key := transitionKey(t, false)
		leaf := f.client.issueWithKey(t, "crl.example", key, uuid.Nil, http.StatusCreated)
		target := publicationTarget(t, f, leaf)
		require.Len(t, leaf.cert.CRLDistributionPoints, 1)
		point := leaf.cert.CRLDistributionPoints[0]
		client, err := NewClient(point, WithNoDefaultIdentity(), WithTransport(f.client.http.Transport), WithTimeout(300*time.Second))
		require.NoError(t, err)
		// The public reader must strip credentials even from a configured client.
		transport := client.client.Client.Transport.(*http.Transport).Clone()
		transport.TLSClientConfig.Certificates = []tls.Certificate{{Certificate: [][]byte{leaf.cert.Raw, leaf.issuer.Raw}, PrivateKey: key}}
		client.client.Client.Transport = transport
		jar, err := cookiejar.New(nil)
		require.NoError(t, err)
		u, err := url.Parse(point)
		require.NoError(t, err)
		jar.SetCookies(u, []*http.Cookie{{Name: "must-not-send", Value: "public-test-marker"}})
		client.client.Client.Jar = jar
		before := f.crlGets.Load()
		observed, err := client.CheckCRLPublicationWithContext(t.Context(), target, nil)
		require.NoError(t, err)
		require.Equal(t, before+1, f.crlGets.Load())
		require.False(t, observed.Present)
		require.Equal(t, point, observed.DistributionPoint)
		apiClient, err := NewClient(f.client.base, WithTransport(f.client.http.Transport))
		require.NoError(t, err)
		_, err = apiClient.RevokeWithContext(t.Context(), &api.RevokeRequest{IssuanceID: leaf.id.String(), OTT: f.token(t, leaf.id.String()), Passive: true}, f.client.http.Transport)
		require.NoError(t, err)
		floor, ok := new(big.Int).SetString(observed.Number, 10)
		require.True(t, ok)
		current, err := client.CheckCRLPublicationWithContext(t.Context(), target, floor)
		require.NoError(t, err)
		require.True(t, current.Present)
		require.False(t, f.crlCredentials.Load())
		require.Len(t, transport.TLSClientConfig.Certificates, 1, "caller transport was mutated")
		require.Same(t, jar, client.client.Client.Jar)
		future, ok := new(big.Int).SetString(current.Number, 10)
		require.True(t, ok)
		future.Add(future, big.NewInt(1))
		result, err := client.CheckCRLPublicationWithContext(t.Context(), target, future)
		require.Error(t, err)
		require.Nil(t, result)
		before = f.crlGets.Load()
		cancelled, cancel := context.WithCancel(t.Context())
		cancel()
		_, err = client.CheckCRLPublicationWithContext(cancelled, target, nil)
		require.ErrorIs(t, err, context.Canceled)
		_, err = client.CheckCRLPublicationWithContext(t.Context(), target, big.NewInt(-1))
		require.Error(t, err)
		for _, bad := range []string{point + "/other", point + "?x=1", point + "#", "file:///etc/passwd", ""} {
			require.Error(t, ValidateCRLPublicationURL(bad, target))
		}
		require.Equal(t, before, f.crlGets.Load())
		insecure := transport.Clone()
		insecure.TLSClientConfig.InsecureSkipVerify = true
		client.client.Client.Transport = insecure
		_, err = client.CheckCRLPublicationWithContext(t.Context(), target, nil)
		require.Error(t, err)
		require.Equal(t, before, f.crlGets.Load())
		if tlsPublication {
			untrusted := transport.Clone()
			untrusted.TLSClientConfig.RootCAs = x509.NewCertPool()
			client.client.Client.Transport = untrusted
			_, err = client.CheckCRLPublicationWithContext(t.Context(), target, nil)
			require.Error(t, err)
			require.Equal(t, before, f.crlGets.Load())
		}
	}
}

// Fault injection changes only the network status after the real CRL handler
// chooses its response. The CRL generator and persistent publication are real.
type redirectCRLResponse struct {
	http.ResponseWriter
	location string
}

func (w redirectCRLResponse) WriteHeader(status int) {
	if status == http.StatusOK {
		w.Header().Set("Location", w.location)
		status = http.StatusFound
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w redirectCRLResponse) Write(data []byte) (int, error) {
	w.WriteHeader(http.StatusOK)
	return w.ResponseWriter.Write(data)
}

func TestQualifiedCRLNoRedirect(t *testing.T) {
	f := newRevocationProfileFixture(t, "", false, revocationFixtureOptions{RedirectCRL: true})
	leaf := f.client.issue(t, "redirect-crl.example", false, uuid.Nil, http.StatusCreated)
	target := publicationTarget(t, f, leaf)
	client, err := NewClient(leaf.cert.CRLDistributionPoints[0], WithTransport(f.client.http.Transport))
	require.NoError(t, err)
	before := f.crlGets.Load()
	result, err := client.CheckCRLPublicationWithContext(t.Context(), target, nil)
	var status *errs.Error
	require.ErrorAs(t, err, &status)
	require.Equal(t, http.StatusFound, status.StatusCode())
	require.Nil(t, result)
	require.Equal(t, before+1, f.crlGets.Load())
}

func TestQualifiedCRLSubjects(t *testing.T) {
	for _, name := range []string{"ML-DSA-65", "SLH-DSA-SHA2-128f", "HashSLH-DSA-SHA2-128f"} {
		t.Run(name, func(t *testing.T) {
			f := newRevocationProfileFixture(t, name, false, revocationFixtureOptions{Publish: true})
			var leaf observedLeaf
			if name == "ML-DSA-65" {
				leaf = f.client.issue(t, "pq-crl.example", true, uuid.Nil, http.StatusCreated)
			} else {
				mode := slhdsa.Pure
				if name == "HashSLH-DSA-SHA2-128f" {
					mode = slhdsa.Hash
				}
				profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128f, mode)
				require.NoError(t, err)
				leaf, _, _ = newSLHRevocationInput(t, f, profile)
			}
			target := publicationTarget(t, f, leaf)
			apiClient, err := NewClient(f.client.base, WithTransport(f.client.http.Transport))
			require.NoError(t, err)
			_, err = apiClient.RevokeWithContext(t.Context(), &api.RevokeRequest{IssuanceID: leaf.id.String(), OTT: f.token(t, leaf.id.String()), Passive: true}, f.client.http.Transport)
			require.NoError(t, err)
			client, err := NewClient(leaf.cert.CRLDistributionPoints[0], WithTransport(f.client.http.Transport))
			require.NoError(t, err)
			result, err := client.CheckCRLPublicationWithContext(t.Context(), target, nil)
			require.NoError(t, err)
			require.True(t, result.Present)
		})
	}
}

func TestQualifiedCRLCLI(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		t.Skip("requires the real CLI binary")
	}
	for _, tlsPublication := range []bool{false, true} {
		f := newRevocationProfileFixture(t, "", false, revocationFixtureOptions{Publish: true, PublicationTLS: tlsPublication})
		leaf := f.client.issue(t, "cli-crl.example", false, uuid.Nil, http.StatusCreated)
		point := leaf.cert.CRLDistributionPoints[0]
		chain := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.cert.Raw}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.issuer.Raw})...)
		path := filepath.Join(t.TempDir(), "target.pem")
		require.NoError(t, os.WriteFile(path, chain, 0600))
		run := func(args ...string) ([]byte, error) {
			ctx, stop := context.WithTimeout(t.Context(), 300*time.Second)
			defer stop()
			output, err := exec.CommandContext(ctx, binary, args...).CombinedOutput()
			require.NoError(t, ctx.Err())
			return output, err
		}
		inspect := []string{"crl", "inspect", "--target-chain=" + path, "--ca=" + f.holderRoot, "--root=" + f.root, "--format=json", "--crl-url=" + point}
		out, err := run(inspect...)
		require.NoError(t, err, "CRL inspection failed")
		var result composite.Publication
		require.NoError(t, json.Unmarshal(out, &result))
		require.False(t, result.Present)
		require.Equal(t, point, result.DistributionPoint)
		revoke := []string{"ca", "revoke", leaf.cert.SerialNumber.String(), "--issuance-id=" + leaf.id.String(), "--token=" + f.token(t, leaf.id.String()), "--ca-url=" + f.client.base, "--root=" + f.root, "--check-crl", "--target-chain=" + path, "--ca-root=" + f.holderRoot}
		posts := f.posts.Load()
		_, err = run(append(revoke, "--crl-url="+point+"/other")...)
		require.Error(t, err)
		require.Equal(t, posts, f.posts.Load(), "mismatched URL must fail before revocation")
		out, err = run(append(revoke, "--crl-url="+point)...)
		require.NoError(t, err, "qualified revocation failed")
		require.Contains(t, string(out), "CRL publication: serial present.")
		require.Equal(t, posts+1, f.posts.Load())
		out, err = run(inspect...)
		require.NoError(t, err)
		require.NoError(t, json.Unmarshal(out, &result))
		require.True(t, result.Present)
		require.False(t, f.crlCredentials.Load())
	}
}
