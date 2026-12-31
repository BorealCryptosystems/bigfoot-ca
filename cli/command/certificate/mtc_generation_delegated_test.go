// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package certificate

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	mtccert "github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/stretchr/testify/require"
)

func generationCLITLS(t *testing.T) (*x509.CertPool, tls.Certificate, tls.Certificate, []byte, []byte) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	rootDER, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	require.NoError(t, err)
	root, err := x509.ParseCertificate(rootDER)
	require.NoError(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(root)
	leaf := func(serial int64, usage x509.ExtKeyUsage) (tls.Certificate, []byte) {
		public, private, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(serial),
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{usage}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}, root, public, key)
		require.NoError(t, err)
		pkcs8, err := x509.MarshalPKCS8PrivateKey(private)
		require.NoError(t, err)
		parsed, err := x509.ParseCertificate(der)
		require.NoError(t, err)
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: private, Leaf: parsed}, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	}
	server, _ := leaf(2, x509.ExtKeyUsageServerAuth)
	client, clientKey := leaf(3, x509.ExtKeyUsageClientAuth)
	return roots, server, client, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER}), clientKey
}

func TestGenerationCLIDelegatedBootstrapOverMutualTLS(t *testing.T) {
	f := newGenerationCLIFixture(t)
	roots, serverIdentity, readerIdentity, rootPEM, keyPEM := generationCLITLS(t)
	server := httptest.NewUnstartedServer(nil)
	origin := "https://" + server.Listener.Addr().String()
	f.document.Distribution, f.document.Logs = "trusted-update", nil
	f.document.Validation = truststate.GenerationValidation{Mode: "delegated", Origin: origin, Role: "subtree-validation-authority"}
	flags := f.writePolicy(t)
	payload, err := os.ReadFile(f.policy)
	require.NoError(t, err)
	sourceDir := t.TempDir()
	approval := truststate.TrustTransitionApproval{PolicyVersion: 1, Digest: sha256.Sum256(payload),
		Validation: f.document.Validation, ServiceSPKI: sha256.Sum256(serverIdentity.Leaf.RawSubjectPublicKeyInfo)}
	publicationCert := filepath.Join(sourceDir, "server.pem")
	require.NoError(t, os.WriteFile(publicationCert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverIdentity.Certificate[0]}), 0600))
	publicationFlags := append(append([]string(nil), flags...), "--generation-evidence=", "--validation-mode=delegated",
		"--validation-origin="+origin, "--validation-role=subtree-validation-authority",
		"--validation-spki-sha256="+hex.EncodeToString(approval.ServiceSPKI[:]), "--publication-certificate="+publicationCert)
	for _, invalid := range []string{"--distribution-root=unused", "--validation-spki-sha256=" + string(bytes.Repeat([]byte("00"), 32))} {
		bad := append(append([]string(nil), publicationFlags...), invalid, f.policy, filepath.Join(sourceDir, "configuration"), filepath.Join(sourceDir, "anchor"))
		_, err := runGenerationCLI(t, bootstrapMTCTrustCommand(), bad...)
		require.Error(t, err)
		_, err = os.Stat(filepath.Join(sourceDir, "configuration"))
		require.True(t, os.IsNotExist(err), "refused publication left trust state")
	}
	_, err = runGenerationCLI(t, bootstrapMTCTrustCommand(), append(publicationFlags, f.policy, filepath.Join(sourceDir, "configuration"), filepath.Join(sourceDir, "anchor"))...)
	require.NoError(t, err)
	source, err := truststate.OpenGenerationFilesForInspection(t.Context(), filepath.Join(sourceDir, "configuration"),
		filepath.Join(sourceDir, "anchor"), f.document.Instance, 1<<20, time.Second)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, source.Close()) })
	handler, err := transport.NewPrivateGenerationTrustUpdateHandler(source.GenerationStore,
		transport.GenerationService{Origin: origin, CertificateDER: serverIdentity.Certificate[0], MaxResponseBytes: 1 << 20},
		sha256.Sum256(readerIdentity.Certificate[0]), transport.Limits{MaxBodyBytes: 1 << 20, MaxConcurrent: 2})
	require.NoError(t, err)
	server.Config.Handler = handler
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{serverIdentity},
		ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert}
	server.StartTLS()
	defer server.Close()
	dir := t.TempDir()
	rootPath, certPath, keyPath := filepath.Join(dir, "roots.pem"), filepath.Join(dir, "client.pem"), filepath.Join(dir, "key.pem")
	require.NoError(t, os.WriteFile(rootPath, rootPEM, 0600))
	require.NoError(t, os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: readerIdentity.Certificate[0]}), 0600))
	require.NoError(t, os.WriteFile(keyPath, keyPEM, 0600))
	flags = append(flags, "--generation-evidence=", "--validation-mode=delegated", "--validation-origin="+origin,
		"--validation-role=subtree-validation-authority", "--validation-spki-sha256="+hex.EncodeToString(approval.ServiceSPKI[:]),
		"--distribution-root="+rootPath, "--distribution-client-cert="+certPath, "--distribution-client-key="+keyPath)
	bad := append(append([]string(nil), flags...), "--validation-spki-sha256="+string(bytes.Repeat([]byte("00"), 32)))
	_, err = runGenerationCLI(t, bootstrapMTCTrustCommand(), append(bad, f.policy, f.configuration, f.anchor)...)
	require.Error(t, err)
	_, err = os.Stat(f.configuration)
	require.True(t, os.IsNotExist(err), "unapproved TLS identity created persistent trust")
	output, err := runGenerationCLI(t, bootstrapMTCTrustCommand(), append(flags, f.policy, f.configuration, f.anchor)...)
	require.NoError(t, err)
	require.Contains(t, string(output), "installed")
	state, err := truststate.OpenGenerationFilesForInspection(t.Context(), f.configuration, f.anchor, f.document.Instance, 1<<20, time.Second)
	require.NoError(t, err)
	snapshot, err := state.ReadGeneration(t.Context(), time.Now())
	require.NoError(t, err)
	require.Equal(t, approval.Digest, snapshot.Digest)
	require.Equal(t, f.document.Validation, snapshot.Document.Validation)
	require.NoError(t, state.Close())
	reader, err := f.openRelativeSource(t, "trusted-update")
	require.NoError(t, err)
	require.Equal(t, "trusted-update", reader.source)
	require.Nil(t, reader.rpc)
	// No retained root was approved by the delegated source.
	require.ErrorIs(t, f.rejectedRelative(t, reader), mtccert.ErrCertificate)
}
