// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package ca

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net"
	"os"
	"path"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/stretchr/testify/require"
)

func TestMTCFamilyGenerationLifecycleCLI(t *testing.T) {
	binary := os.Getenv("BIGFOOT_MTC_CLI_BIN")
	if binary == "" {
		t.Skip("real CLI required")
	}
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			x := newMTCFamilyConfigurationFixture(t, driver)
			m := x.config.MTC
			duration := &provisioner.Duration{Duration: 300 * time.Second}
			m.Lifecycle = &config.MTCLifecycleConfig{
				ClientCert: m.GuardClientCert, ClientKey: m.GuardClientKey,
				StateStore:     &db.Config{Type: driver, DataSource: filepath.Join(t.TempDir(), "state")},
				AnchorStore:    &db.Config{Type: driver, DataSource: filepath.Join(t.TempDir(), "anchor")},
				MaxPolicyBytes: 1 << 20, MaxCheckpointBytes: 64 << 10, MaxLandmarkBytes: 64 << 10, MaxActiveLandmarks: 8,
				MaxTileRequests: 32, MaxProofBytes: 64 << 10, MaxProofHeaderBytes: 16 << 10, MaxReplayRecords: 8,
				MaxCheckpointAge: duration, MaxFutureSkew: &provisioner.Duration{}, MaxProofLifetime: duration, ProofClockSkew: &provisioner.Duration{},
			}
			configureGenerationLifecycle(t, x.config)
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
			_, oldKey, err := ed25519.GenerateKey(rand.Reader)
			require.NoError(t, err)
			encrypted, err := pemutil.Serialize(oldKey, pemutil.WithPassword([]byte("password")))
			require.NoError(t, err)
			oldKeyFile := invocation.file(t, "previous.key", pem.EncodeToMemory(encrypted))
			password := invocation.file(t, "password", []byte("password"))
			var oldLeaf, firstLeaf *x509.Certificate
			var oldDER []byte
			var firstCertificateID, firstOrderURL string
			var policyFile, oldFile string
			for number, operation := range []string{"issue", "renew", "rekey"} {
				t.Logf("CLI %s: new journal %d", operation, number+1)
				if number > 0 {
					waitMTCFamilyService(t, finished, func() bool {
						_, current, err := instance.mtc.family.family.Current(t.Context())
						require.NoError(t, err)
						return current == uint16(number+1)
					})
				}
				if operation == "rekey" {
					first, err := client.FetchMTCOrderContext(t.Context(), firstOrderURL, 1<<20)
					require.NoError(t, err)
					bundle, err := client.FetchMTCBundleContext(t.Context(), first.CertificateURL, 1<<20)
					require.NoError(t, err)
					require.Len(t, bundle.AlternateURLs, 1)
					var relative MTCBundle
					waitMTCFamilyService(t, finished, func() bool {
						relative, err = client.FetchMTCBundleContext(t.Context(), bundle.AlternateURLs[0], 1<<20)
						require.NoError(t, err)
						return !relative.Pending
					})
					origin, err := certificate.LogOrigin(m.CAID, 1)
					require.NoError(t, err)
					prior, err := instance.mtc.gate.SelectMTCIssuer(t.Context(), &origin)
					require.NoError(t, err)
					previous := prior.(acme.MTCLifecycleIssuer)
					relativeDER := mtcFamilyBundleLeaf(t, relative)
					verified, err := previous.VerifyMTCLifecyclePrevious(t.Context(), relativeDER)
					require.NoError(t, err)
					require.Equal(t, firstLeaf.RawTBSCertificate, verified.RawTBSCertificate)
					damaged := append([]byte(nil), relativeDER...)
					damaged[len(damaged)-1] ^= 1
					_, err = previous.VerifyMTCLifecyclePrevious(t.Context(), damaged)
					require.Error(t, err)
				}
				key := oldKey
				if operation == "rekey" {
					_, key, err = ed25519.GenerateKey(rand.Reader)
					require.NoError(t, err)
				}
				template := &x509.CertificateRequest{IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
				if oldLeaf != nil {
					template.Subject = oldLeaf.Subject
				}
				csr, err := x509.CreateCertificateRequest(rand.Reader, template, key)
				require.NoError(t, err)
				csrFile := invocation.file(t, operation+".csr", csr)
				receiptFile := filepath.Join(invocation.dir, operation+".json")
				args := []string{"issue-mtc", directory, accountFile, csrFile, receiptFile, "--root", m.TransportRoot, "--http-listen", challenge}
				if number > 0 {
					args = append(args, "--lifecycle-operation", operation, "--proof-lifetime", "60s", "--previous-certificate", oldFile, "--previous-key", oldKeyFile, "--previous-key-password-file", password, "--trust-policy", policyFile)
				}
				runMTCFamilyClientCommand(t, invocation, false, args...)
				raw, err := os.ReadFile(receiptFile)
				require.NoError(t, err)
				var receipt struct{ OrderURL string }
				require.NoError(t, json.Unmarshal(raw, &receipt))
				var order *acme.Order
				waitMTCFamilyService(t, finished, func() bool {
					order, err = instance.acmeDB.GetOrder(t.Context(), path.Base(receipt.OrderURL))
					require.NoError(t, err)
					require.NotEqual(t, acme.StatusInvalid, order.Status)
					return order.Status == acme.StatusValid
				})
				issued, err := instance.acmeDB.GetCertificate(t.Context(), order.CertificateID)
				require.NoError(t, err)
				require.Equal(t, uint64(number+1)<<48, issued.Leaf.SerialNumber.Uint64())
				if number > 0 {
					require.NotNil(t, order.MTCLifecycle)
					require.Equal(t, operation, order.MTCLifecycle.Operation)
					origin, err := certificate.LogOrigin(m.CAID, uint16(number))
					require.NoError(t, err)
					require.Equal(t, origin, order.MTCLifecycle.PreviousOrigin)
				}
				if number == 0 {
					firstCertificateID = order.CertificateID
					firstOrderURL = receipt.OrderURL
					firstLeaf = issued.Leaf
					oldDER = firstLeaf.Raw
				}
				if number < 2 {
					oldLeaf = issued.Leaf
					oldFile = invocation.file(t, operation+"-previous.der", oldLeaf.Raw)
					trust := instance.mtc.options.Runtime.Trust
					trust.Now = time.Now()
					trust.LogNumber = uint16(number + 1)
					policy, err := transport.EncodeTrustPolicy(trust, nil)
					require.NoError(t, err)
					policyFile = invocation.file(t, operation+"-policy.json", policy)
				}
			}
			retained, err := instance.acmeDB.GetCertificate(t.Context(), firstCertificateID)
			require.NoError(t, err)
			require.Equal(t, oldDER, retained.Leaf.Raw)
			future, err := certificate.LogOrigin(m.CAID, 4)
			require.NoError(t, err)
			_, err = instance.mtc.gate.SelectMTCIssuer(t.Context(), &future)
			require.Error(t, err)
		})
	}
}
