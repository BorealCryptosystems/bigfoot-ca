// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/stretchr/testify/require"
)

func TestMTCGenerationCRLSources(t *testing.T) {
	for _, source := range []string{"published", "file"} {
		t.Run(source, func(t *testing.T) {
			runConfiguredMTCServiceCase(t, nil, func(cfg *config.Config) {
				configured, err := pemutil.ReadCertificate(cfg.MTC.CACertificatePath)
				require.NoError(t, err)
				root, err := pemutil.ReadCertificate(cfg.Root[0])
				require.NoError(t, err)
				configureGenerationLifecycle(t, cfg, func(document *truststate.TrustGenerationV1) {
					document.Revocation, document.MaxCRLBytes, document.MaxCRLEntries = "crl", 1<<20, 100
					document.Mode = certificate.TrustPKIX
					document.CACertificateDER = configured.Raw
					document.RootsDER = [][]byte{root.Raw}
					document.MaxChainBytes, document.MaxChainCertificates = 256<<10, 3
					document.MaxNameWork, document.MaxPolicyWork = 10000, 10000
				})
				cfg.MTC.Lifecycle.CRLSource = source
				if source == "file" {
					cfg.MTC.Lifecycle.CRLFile = filepath.Join(t.TempDir(), "current.crl")
				}
			}, func(t *testing.T, ca *CA, err error, cfg *config.Config, _ mtcOptions, _ []net.Listener) {
				require.NoError(t, err)
				now := time.Now().UTC()
				public, _, err := ed25519.GenerateKey(rand.Reader)
				require.NoError(t, err)
				spki, err := x509.MarshalPKIXPublicKey(public)
				require.NoError(t, err)
				requestID := [32]byte{1}
				_, err = ca.mtc.runtime.Issuer.Submit(requestID, &x509.Certificate{
					Subject: pkix.Name{CommonName: "127.0.0.1"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
					NotBefore: now.Add(-time.Minute), NotAfter: now.Add(10 * time.Minute),
					KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
				}, spki)
				require.NoError(t, err)
				advanced, err := ca.mtc.runtime.Worker.Step(t.Context())
				require.NoError(t, err)
				require.True(t, advanced)
				standalone, err := ca.mtc.runtime.Issuer.Complete(t.Context(), requestID, now)
				require.NoError(t, err)
				require.NoError(t, ca.auth.GenerateMTCCRL(t.Context(), ca.mtc.runtime.Issuer, ca.mtc.options.CACertificateDER, now))
				published, err := ca.auth.GetCertificateRevocationList()
				require.NoError(t, err)
				file := cfg.MTC.Lifecycle.CRLFile
				if source == "file" {
					_, err = ca.mtc.gate.validator.VerifyPrevious(t.Context(), standalone)
					require.Error(t, err, "missing file must not fall back to published CRL")
					require.NoError(t, os.WriteFile(file, published.Data, 0600))
				}
				verified, err := ca.mtc.gate.validator.VerifyPrevious(t.Context(), standalone)
				require.NoError(t, err)
				require.Equal(t, standalone, verified.Raw)
				if source == "file" {
					info, err := os.Stat(file)
					require.NoError(t, err)
					damaged := append([]byte(nil), published.Data...)
					damaged[len(damaged)-1] ^= 1
					for _, data := range [][]byte{damaged, nil, make([]byte, (1<<20)+1)} {
						require.NoError(t, os.WriteFile(file, data, 0600))
						require.NoError(t, os.Chtimes(file, info.ModTime(), info.ModTime()))
						_, err = ca.mtc.gate.validator.VerifyPrevious(t.Context(), standalone)
						require.Error(t, err, "mtime must not cache trusted bytes")
					}
					require.NoError(t, os.WriteFile(file, published.Data, 0600))
					_, err = ca.mtc.gate.validator.VerifyPrevious(t.Context(), standalone)
					require.NoError(t, err, "failed read must not poison trust state")
				}
			})
		})
	}
}

func TestMTCLifecycleCRLSourceRefusals(t *testing.T) {
	for _, selected := range []*config.MTCLifecycleConfig{
		nil,
		{CRLSource: "published"},
		{TrustMode: "generation"},
		{TrustMode: "generation", CRLSource: "other"},
		{TrustMode: "generation", CRLSource: "published", CRLFile: "unexpected"},
		{TrustMode: "generation", CRLSource: "file"},
	} {
		_, err := loadMTCLifecycleCRLSource(selected)
		require.Error(t, err)
	}
	for _, selected := range []*config.MTCLifecycleConfig{{}, {TrustMode: "generation", CRLSource: "published"}} {
		reader, err := loadMTCLifecycleCRLSource(selected)
		require.NoError(t, err)
		require.Nil(t, reader)
	}
}
