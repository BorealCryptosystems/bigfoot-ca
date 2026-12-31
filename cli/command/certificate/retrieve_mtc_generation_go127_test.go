// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package certificate

import (
	"bytes"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/stretchr/testify/require"
)

func TestGenerationRetrieveLocalAndRefusals(t *testing.T) {
	f := newGenerationCLIFixture(t)
	flags := f.writePolicy(t)
	_, err := runGenerationCLI(t, bootstrapMTCTrustCommand(), append(flags, f.policy, f.configuration, f.anchor)...)
	require.NoError(t, err)
	payload, err := os.ReadFile(f.policy)
	require.NoError(t, err)
	args := append(f.identityFlags(), "--generation", "--log-number=1", "--representation=landmark-relative",
		"--trust-state-config="+f.configuration, "--trust-state-anchor="+f.anchor)
	command := retrieveMTCCommand()
	reader, err := openGenerationMTCReader(t.Context(), mtcOptionContext(t, command, args...), payload, 1<<20)
	require.NoError(t, err)
	der, err := os.ReadFile(f.certificate)
	require.NoError(t, err)
	properties, err := transport.LandmarkPropertiesPEM(f.document.Instance.CAID, 1, 1)
	require.NoError(t, err)
	bundle := ca.MTCBundle{PEM: append(properties, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)}
	path := filepath.Join(t.TempDir(), "relative.pem")
	require.NoError(t, reader.writeRelative(t.Context(), der, bundle, path))
	output, err := os.ReadFile(path)
	require.NoError(t, err)
	require.NotContains(t, string(output), "CERTIFICATE PROPERTIES")
	block, rest := pem.Decode(output)
	require.NotNil(t, block)
	require.Equal(t, "CERTIFICATE", block.Type)
	require.Equal(t, der, block.Bytes)
	require.Empty(t, rest)
	require.Error(t, reader.writeRelative(t.Context(), der, bundle, path), "must not overwrite")
	// Standalone and relative output share the canonical writer. Untrusted
	// properties are never copied; foreign blocks are rejected before output.
	canonical := filepath.Join(t.TempDir(), "standalone.pem")
	require.NoError(t, reader.writeValidatedCertificate(t.Context(), der, canonical, nil))
	written, err := os.ReadFile(canonical)
	require.NoError(t, err)
	require.Equal(t, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), written)
	require.Error(t, reader.writeValidatedCertificate(t.Context(), der, canonical, nil))
	extra := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "UNTRUSTED METADATA", Bytes: []byte("ignored")})...)
	_, err = decodeMTCBundle(extra, reader.trust)
	require.Error(t, err)

	bad := bytes.Clone(der)
	bad[0] ^= 1
	rejected := filepath.Join(t.TempDir(), "bad.pem")
	require.Error(t, reader.writeRelative(t.Context(), bad, bundle, rejected))
	_, err = os.Stat(rejected)
	require.True(t, os.IsNotExist(err))
	require.NoError(t, reader.close())
	for _, tc := range []struct{ override, reason string }{
		{"--public", "do not override it with --public"},
		{"--distribution-url=https://example.test", "private distribution options are not used"},
		{"--distribution-timeout=300s", "C2SP overrides are not used"},
		{"--log-number=0", "requires --log-number in 1..65535"},
		{"--max-entry-bundle-bytes=123", "entry bundle bounds apply only to public C2SP"},
		{"--crl-file=absent", "--crl-file is not applicable"},
	} {
		t.Run(tc.override, func(t *testing.T) {
			options := append(append([]string(nil), args...), tc.override)
			refused, err := openGenerationMTCReader(t.Context(), mtcOptionContext(t, command, options...), payload, 1<<20)
			require.ErrorContains(t, err, tc.reason)
			require.Nil(t, refused)
		})
	}
	altered := bytes.Clone(payload)
	altered[0] ^= 1
	refused, err := openGenerationMTCReader(t.Context(), mtcOptionContext(t, command, args...), altered, 1<<20)
	require.ErrorContains(t, err, "differs from the active durable document")
	require.Nil(t, refused)
	// Failed opens release both files; the valid pair remains immediately usable.
	reader, err = openGenerationMTCReader(t.Context(), mtcOptionContext(t, command, args...), payload, 1<<20)
	require.NoError(t, err)
	require.NoError(t, reader.view.Current(t.Context(), time.Now()))
	require.NoError(t, reader.close())
}
