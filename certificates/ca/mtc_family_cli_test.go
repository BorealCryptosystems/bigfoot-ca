// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package ca

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/stretchr/testify/require"
)

func TestMTCFamilyClientCLI(t *testing.T) {
	binary, caBinary := os.Getenv("BIGFOOT_CLI_BIN"), os.Getenv("BIGFOOT_CA_BIN")
	if binary == "" || caBinary == "" {
		t.Skip("requires the real CA and client CLI binaries")
	}
	t.Setenv("BIGFOOT_MTC_CLI_BIN", binary)
	x := newMTCFamilyConfigurationFixture(t, "bbolt")
	x.config.AuthorityConfig.Provisioners[0].(*provisioner.ACME).Claims = &provisioner.Claims{
		DefaultTLSDur: &provisioner.Duration{Duration: 10 * time.Minute},
	}
	require.NoError(t, x.config.Save(x.configPath))
	check := exec.CommandContext(t.Context(), caBinary, "config", "check", x.configPath, "--json")
	output, err := check.Output()
	require.NoError(t, err)
	var report struct {
		Valid bool   `json:"valid"`
		Role  string `json:"role"`
	}
	require.NoError(t, json.Unmarshal(output, &report))
	require.True(t, report.Valid)
	require.Equal(t, "mtc", report.Role)
	instance, err := New(x.config, WithPassword([]byte("password")),
		WithLocalStoreInitialization(true), WithTLSConfig(&tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{x.identity},
		}))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, instance.Stop()) })
	challengeAddress := prepareMTCChallengeListener(t, instance)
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
	cli := mtcCLIInvocation{
		binary:  binary,
		dir:     t.TempDir(),
		secrets: [][]byte{account},
	}
	accountFile := cli.file(t, "account.json", account)
	root, err := pemutil.ReadCertificate(x.config.Root[0])
	require.NoError(t, err)
	store := instance.acmeDB
	var firstLeaf, firstPolicy, firstOrder string
	for number := uint16(1); number <= 2; number++ {
		_, key, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
			IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		}, key)
		require.NoError(t, err)
		csrFile := cli.file(t, fmt.Sprintf("csr-%d.der", number), csrDER)
		receiptFile := filepath.Join(cli.dir, fmt.Sprintf("receipt-%d.json", number))
		runMTCFamilyClientCommand(t, cli, false, "issue-mtc", directory, accountFile, csrFile, receiptFile,
			"--root", x.config.MTC.TransportRoot, "--http-listen", challengeAddress)
		receiptBytes, err := os.ReadFile(receiptFile)
		require.NoError(t, err)
		var receipt struct {
			DirectoryURL string `json:"directoryURL"`
			AccountURL   string `json:"accountURL"`
			OrderURL     string `json:"orderURL"`
		}
		require.NoError(t, json.Unmarshal(receiptBytes, &receipt))
		require.Equal(t, directory, receipt.DirectoryURL)
		require.Equal(t, client.AccountURL(), receipt.AccountURL)
		require.NotEmpty(t, receipt.OrderURL)
		var order *acme.Order
		waitMTCFamilyService(t, finished, func() bool {
			order, err = store.GetOrder(t.Context(), path.Base(receipt.OrderURL))
			require.NoError(t, err)
			require.NotEqual(t, acme.StatusInvalid, order.Status)
			return order.Status == acme.StatusValid
		})
		persisted, err := store.GetCertificate(t.Context(), order.CertificateID)
		require.NoError(t, err)
		require.Equal(t, uint64(number)<<48, persisted.Leaf.SerialNumber.Uint64())
		trust := instance.mtc.options.Runtime.Trust
		trust.Mode, trust.LogNumber = certificate.TrustPKIX, number
		trust.Purpose, trust.DNSName = x509.ExtKeyUsageServerAuth, "127.0.0.1"
		trust.CACertificateDER = instance.mtc.options.CACertificateDER
		trust.Roots = x509.NewCertPool()
		trust.Roots.AddCert(root)
		trust.MaxChainCertificates, trust.MaxChainBytes = 3, 256<<10
		trust.MaxNameWork, trust.MaxPolicyWork = 10000, 10000
		trust.Now = time.Now().UTC()
		policy, err := transport.EncodeTrustPolicy(trust, [][]byte{root.Raw})
		require.NoError(t, err)
		policyFile := cli.file(t, fmt.Sprintf("policy-%d.json", number), policy)
		leafFile := filepath.Join(cli.dir, fmt.Sprintf("leaf-%d.pem", number))
		runMTCFamilyClientCommand(t, cli, false, "retrieve-mtc", directory, receipt.AccountURL,
			accountFile, receipt.OrderURL, leafFile, "--root", x.config.MTC.TransportRoot,
			"--trust-policy", policyFile)
		bundle, err := os.ReadFile(leafFile)
		require.NoError(t, err)
		require.Equal(t, persisted.Leaf.Raw, mtcFamilyBundleLeaf(t, MTCBundle{PEM: bundle}))
		runMTCFamilyClientCommand(t, cli, false, "verify-mtc", leafFile, "--trust-policy", policyFile)
		if number == 1 {
			firstLeaf, firstPolicy, firstOrder = leafFile, policyFile, receipt.OrderURL
		} else {
			runMTCFamilyClientCommand(t, cli, true, "verify-mtc", firstLeaf, "--trust-policy", policyFile)
		}
	}
	// Retrieve the first journal after the next journal has issued a certificate.
	// The output must still be the exact stored representation, not a new issue.
	oldOutput := filepath.Join(cli.dir, "first-again.pem")
	runMTCFamilyClientCommand(t, cli, false, "retrieve-mtc", directory, client.AccountURL(),
		accountFile, firstOrder, oldOutput, "--root", x.config.MTC.TransportRoot,
		"--trust-policy", firstPolicy)
	original, err := os.ReadFile(firstLeaf)
	require.NoError(t, err)
	retrieved, err := os.ReadFile(oldOutput)
	require.NoError(t, err)
	require.Equal(t, original, retrieved)
	runMTCFamilyClientCommand(t, cli, true, "revoke-mtc", directory, client.AccountURL(),
		accountFile, firstLeaf, "--root", x.config.MTC.TransportRoot,
		"--trust-policy", firstPolicy, "--reason", "7")
	runMTCFamilyClientCommand(t, cli, false, "revoke-mtc", directory, client.AccountURL(),
		accountFile, firstLeaf, "--root", x.config.MTC.TransportRoot,
		"--trust-policy", firstPolicy, "--reason", "1")
	status, encodedCRL, err := mtcFamilyHTTPRead(x.public, http.MethodGet, x.config.MTC.Public.CRLURL)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, status)
	crl, err := x509.ParseRevocationList(encodedCRL)
	require.NoError(t, err)
	issuer, err := x509.ParseCertificate(instance.mtc.options.CACertificateDER)
	require.NoError(t, err)
	require.NoError(t, crl.CheckSignatureFrom(issuer))
	require.Len(t, crl.RevokedCertificateEntries, 1)
	require.Equal(t, uint64(1)<<48, crl.RevokedCertificateEntries[0].SerialNumber.Uint64())
	require.Equal(t, 1, crl.RevokedCertificateEntries[0].ReasonCode)
	_, current, err := instance.mtc.family.family.Current(t.Context())
	require.NoError(t, err)
	require.Equal(t, uint16(3), current)
}

func runMTCFamilyClientCommand(t *testing.T, cli mtcCLIInvocation, reject bool, args ...string) []byte {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), cli.binary, append([]string{"certificate"}, args...)...)
	cmd.Env = append(os.Environ(), "BIGFOOTPATH="+filepath.Join(cli.dir, "profile"))
	output, err := cmd.CombinedOutput()
	for _, secret := range cli.secrets {
		if len(secret) != 0 {
			require.False(t, bytes.Contains(output, secret), "CLI exposed fixture key material")
		}
	}
	require.NotContains(t, string(output), "PRIVATE KEY")
	require.NotContains(t, string(output), "panic:")
	require.NotContains(t, string(output), "flag redefined")
	if reject {
		require.Error(t, err, "%s must refuse", args[0])
	} else {
		require.NoError(t, err, "%s: %s", args[0], output)
	}
	return output
}
