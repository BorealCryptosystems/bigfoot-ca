// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/stretchr/testify/require"
)

func TestBoundFinalizeSignedRequest(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		DNSNames: []string{"request.example.test"},
	}, key)
	require.NoError(t, err)
	f := &FinalizeRequest{CSR: base64.RawURLEncoding.EncodeToString(der)}
	require.NoError(t, f.validateBoundRequest())
	require.Equal(t, der, f.csr.Raw)
	require.Equal(t, der, f.signatureRequest.RawDER())
	damaged := append([]byte(nil), der...)
	damaged[len(damaged)-1] ^= 1
	for _, invalid := range []string{
		"", "!", base64.RawURLEncoding.EncodeToString(damaged),
		strings.Repeat("A", base64.RawURLEncoding.EncodedLen(composite.MaxTransportChainDERBytes)+1),
	} {
		f.CSR = invalid
		require.Error(t, f.validateBoundRequest())
		require.Nil(t, f.csr)
		require.Empty(t, f.signatureRequest.RawDER())
	}
	var absent *FinalizeRequest
	require.Error(t, absent.validateBoundRequest())
}
