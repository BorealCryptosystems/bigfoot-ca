// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/urfave/cli"
)

func TestSelectedTokenCSRFraming(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "bound.example"},
	}, key)
	require.NoError(t, err)
	encoded := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
	for _, tc := range []struct {
		name  string
		data  []byte
		valid bool
	}{
		{"DER", der, true},
		{"PEM", encoded, true},
		{"space", append([]byte(" \n"), encoded...), true},
		{"two", bytes.Repeat(encoded, 2), false},
		{"prefix", append([]byte("unrecognized\n"), encoded...), false},
		{"suffix", append(bytes.Clone(encoded), []byte("unrecognized")...), false},
		{"headers", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Headers: map[string]string{"extra": "value"}, Bytes: der}), false},
		{"trailing DER", append(bytes.Clone(der), 0), false},
		{"invalid", []byte("invalid CSR"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "request")
			require.NoError(t, os.WriteFile(path, tc.data, 0600))
			csr, err := readSelectedTokenCSR(nil, path)
			if !tc.valid {
				require.Error(t, err)
				require.Nil(t, csr)
				return
			}
			require.NoError(t, err)
			require.Equal(t, der, csr.Raw)
		})
	}
	set := flag.NewFlagSet(t.Name(), flag.ContinueOnError)
	set.Int64("composite-max-bytes", 0, "")
	require.NoError(t, set.Parse([]string{"--composite-max-bytes=8"}))
	ctx := cli.NewContext(cli.NewApp(), flag.NewFlagSet("child", flag.ContinueOnError), cli.NewContext(cli.NewApp(), set, nil))
	path := filepath.Join(t.TempDir(), "large")
	require.NoError(t, os.WriteFile(path, encoded, 0600))
	_, err = readSelectedTokenCSR(ctx, path)
	require.ErrorContains(t, err, "exceeds")
}
