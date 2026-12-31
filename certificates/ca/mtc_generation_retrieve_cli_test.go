// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package ca

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ldp"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/stretchr/testify/require"
)

// The CLI issues once over real ACME/HTTP-01, then retrieves the same issuance
// through the actual CA public LDP endpoint and a new pinned generation. The
// family fixture uses real guard/mirror services and capacity-triggered rotation.
func TestGenerationRetrieveCLIRealACMELDP(t *testing.T) {
	binary := os.Getenv("BIGFOOT_MTC_CLI_BIN")
	if binary == "" {
		t.Skip("real client CLI executable required")
	}
	x := newMTCFamilyConfigurationFixture(t, "bbolt")
	x.config.AuthorityConfig.Provisioners[0].(*provisioner.ACME).Claims = &provisioner.Claims{DefaultTLSDur: &provisioner.Duration{Duration: 10 * time.Minute}}
	instance, err := New(x.config, WithPassword([]byte("password")), WithLocalStoreInitialization(true), WithTLSConfig(&tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{x.identity}}))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, instance.Stop()) })
	challenge := prepareMTCChallengeListener(t, instance)
	for _, listener := range x.reserved {
		require.NoError(t, listener.Close())
	}
	x.reserved = nil
	finished, stop := runMTCFamilyConfiguredCA(t, instance)
	defer stop()
	directory := x.config.ACMEPublicURL + "/acme/mtc-test/directory"
	client, err := NewACMEClient(directory, nil, WithTransport(x.public.Transport))
	require.NoError(t, err)
	account, err := json.Marshal(client.Key)
	require.NoError(t, err)
	defer clear(account)
	invocation := mtcCLIInvocation{binary: binary, dir: t.TempDir(), secrets: [][]byte{account}}
	accountFile := invocation.file(t, "account.json", account)
	_, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}, key)
	require.NoError(t, err)
	csrFile := invocation.file(t, "request.der", csr)
	receiptFile := filepath.Join(invocation.dir, "receipt.json")
	runMTCFamilyClientCommand(t, invocation, false, "issue-mtc", directory, accountFile, csrFile, receiptFile, "--root", x.config.MTC.TransportRoot, "--http-listen", challenge)
	receiptBytes, err := os.ReadFile(receiptFile)
	require.NoError(t, err)
	var receipt struct{ AccountURL, OrderURL string }
	require.NoError(t, json.Unmarshal(receiptBytes, &receipt))
	require.Equal(t, client.AccountURL(), receipt.AccountURL)
	var order *acme.Order
	waitMTCFamilyService(t, finished, func() bool {
		order, err = instance.acmeDB.GetOrder(t.Context(), path.Base(receipt.OrderURL))
		require.NoError(t, err)
		require.NotEqual(t, acme.StatusInvalid, order.Status)
		return order.Status == acme.StatusValid
	})
	persisted, err := instance.acmeDB.GetCertificate(t.Context(), order.CertificateID)
	require.NoError(t, err)
	require.Equal(t, uint64(1)<<48, persisted.Leaf.SerialNumber.Uint64())
	// Wait only for the application's normal landmark publication. These reads
	// cannot create a certificate or complete an issuance.
	primary, err := client.FetchMTCOrderContext(t.Context(), receipt.OrderURL, 1<<20)
	require.NoError(t, err)
	bundle, err := client.FetchMTCBundleContext(t.Context(), primary.CertificateURL, 1<<20)
	require.NoError(t, err)
	require.Len(t, bundle.AlternateURLs, 1)
	waitMTCFamilyService(t, finished, func() bool {
		relative, err := client.FetchMTCBundleContext(t.Context(), bundle.AlternateURLs[0], 1<<20)
		require.NoError(t, err)
		return !relative.Pending
	})
	endpoint := x.config.MTC.Public.PrefixURL + "/1/ldp"
	waitMTCFamilyService(t, finished, func() bool {
		status, _, err := mtcFamilyHTTPRead(x.public, http.MethodGet, endpoint+"?v=3&st=0&ed=1")
		require.NoError(t, err)
		return status == http.StatusOK
	})
	status, crl, err := mtcFamilyHTTPRead(x.public, http.MethodGet, x.config.MTC.Public.CRLURL)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, status)
	crlFile := invocation.file(t, "current.crl", crl)
	root, err := pemutil.ReadCertificate(x.config.Root[0])
	require.NoError(t, err)
	tlsRoot, err := pemutil.ReadCertificate(x.config.MTC.TransportRoot)
	require.NoError(t, err)
	m := x.config.MTC
	doc := truststate.TrustGenerationV1{
		FormatVersion: 1, Instance: truststate.TrustInstancePin{FormatVersion: 1, AuthorityID: x.config.AuthorityConfig.AuthorityID,
			CAID: m.CAID, CAAlgorithm: "ML-DSA-44", CAPublic: m.CAPublic, MerkleAlgorithm: "RFC9162-SHA256"},
		PolicyVersion: 1, ExpiresAt: time.Now().Add(time.Hour).Unix(), Distribution: "ldp-amendment-v3",
		Continuity: &truststate.ContinuityPolicy{Sources: []string{"ldp-amendment-v3", "files"}, AllowBootstrap: true, MaxAgeSeconds: 3600, FutureSkewSeconds: 0},
		Validation: truststate.GenerationValidation{Mode: "local"}, LogRange: truststate.GenerationLogRange{First: 1, Last: 3},
		Cosigners: []truststate.GenerationCosigner{
			{ID: m.CAID, Role: "issuer", Algorithm: "ML-DSA-44", Public: m.CAPublic, Required: true},
			{ID: m.MirrorID, Role: "mirror", Algorithm: "ML-DSA-44", Public: m.MirrorPublic, Required: true}},
		MinimumValid: 2, Revocation: "crl", MaxCRLBytes: 64 << 10, MaxCRLEntries: 8, Mode: certificate.TrustPKIX,
		CACertificateDER: instance.mtc.options.CACertificateDER, RootsDER: [][]byte{root.Raw}, Purpose: x509.ExtKeyUsageServerAuth, DNSName: "127.0.0.1",
		MaxChainCertificates: 3, MaxChainBytes: 256 << 10, MaxNameWork: 10000, MaxPolicyWork: 10000, Limits: certificate.DefaultLimits(),
		LDP: &ldp.RetrievalPolicy{ExperimentalOID: m.LDP.ExperimentalOID, AllowedBaseURIs: []string{endpoint}, AllowedCIDRs: []string{"127.0.0.0/8"},
			TLSRootsDER: [][]byte{tlsRoot.Raw}, MaxURIBytes: 4096, MaxResponseBytes: 1 << 20, MaxLandmarkBytes: 64 << 10, MaxActiveLandmarks: 8,
			MaxProofs: 3, MaxHashesPerProof: 96, MaxSignatures: 2, TimeoutSeconds: 300, MaxCheckpointAgeSeconds: 3600, MaxFutureSkewSeconds: 0},
	}
	pin, err := truststate.EncodeTrustInstancePin(doc.Instance)
	require.NoError(t, err)
	pinHash := sha256.Sum256(pin)
	payload, err := truststate.EncodeTrustGenerationV1(doc, time.Now(), 1<<20)
	require.NoError(t, err)
	policyHash := sha256.Sum256(payload)
	pinFile := invocation.file(t, "pin.json", pin)
	policyFile := invocation.file(t, "generation.json", payload)
	configuration, anchor := filepath.Join(invocation.dir, "configuration.db"), filepath.Join(invocation.dir, "anchor.db")
	identity := []string{"--generation", "--instance-pin", pinFile, "--instance-pin-sha256", hex.EncodeToString(pinHash[:])}
	boot := []string{"bootstrap-mtc-trust", policyFile, configuration, anchor, "--policy-version", "1", "--policy-sha256", hex.EncodeToString(policyHash[:])}
	runMTCFamilyClientCommand(t, invocation, false, append(boot, identity...)...)
	common := append(append([]string(nil), identity...), "--log-number", "1", "--root", m.TransportRoot, "--trust-policy", policyFile,
		"--trust-state-config", configuration, "--trust-state-anchor", anchor, "--crl-file", crlFile)
	standalonePath := filepath.Join(invocation.dir, "standalone.pem")
	read := []string{"retrieve-mtc", directory, receipt.AccountURL, accountFile, receipt.OrderURL, standalonePath}
	runMTCFamilyClientCommand(t, invocation, false, append(read, common...)...)
	for attempt := 0; attempt < 2; attempt++ {
		relativePath := filepath.Join(t.TempDir(), "relative.pem")
		read[5] = relativePath
		relativeArgs := append(append(append([]string(nil), read...), common...), "--representation", "landmark-relative")
		if attempt == 1 {
			relativeArgs = append(relativeArgs, "--source", "ldp-amendment-v3")
		}
		started := time.Now()
		runMTCFamilyClientCommand(t, invocation, false, relativeArgs...)
		t.Logf("relative retrieval attempt=%d elapsed=%s", attempt, time.Since(started))
		wire, err := os.ReadFile(relativePath)
		require.NoError(t, err)
		require.NotContains(t, string(wire), "CERTIFICATE PROPERTIES")
		block, _ := pem.Decode(wire)
		require.NotNil(t, block)
		leaf, err := x509.ParseCertificate(block.Bytes)
		require.NoError(t, err)
		require.True(t, bytes.Equal(leaf.RawTBSCertificate, persisted.Leaf.RawTBSCertificate))
		failure := runMTCFamilyClientCommand(t, invocation, true, relativeArgs...)
		require.Contains(t, string(failure), "write generation-validated MTC certificate")
		require.Contains(t, string(failure), "output already exists")
		unchanged, err := os.ReadFile(relativePath)
		require.NoError(t, err)
		require.Equal(t, wire, unchanged)
	}
	files, err := truststate.OpenGenerationFilesForInspection(t.Context(), configuration, anchor, doc.Instance, 1<<20, 300*time.Second)
	require.NoError(t, err)
	heads, err := files.ExportGenerationHeads(t.Context())
	require.NoError(t, err)
	require.Len(t, heads.Heads, 1)
	require.Equal(t, uint16(1), heads.Heads[0].Log)
	require.Equal(t, uint64(1), heads.Heads[0].Size)
	require.NoError(t, files.Close())
	// Wrong pin fails before network/output; issuance identity remains unchanged.
	read[5] = filepath.Join(invocation.dir, "refused.pem")
	rejected := append(append(append([]string(nil), read...), common...), "--instance-pin-sha256", string(bytes.Repeat([]byte("00"), 32)))
	failure := runMTCFamilyClientCommand(t, invocation, true, rejected...)
	require.Contains(t, string(failure), "instance pin differs from its independently approved digest")
	_, err = os.Stat(read[5])
	require.True(t, os.IsNotExist(err))
	again, err := instance.acmeDB.GetCertificate(t.Context(), order.CertificateID)
	require.NoError(t, err)
	require.Equal(t, persisted.Leaf.Raw, again.Leaf.Raw)
}
