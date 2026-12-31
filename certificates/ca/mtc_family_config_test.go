// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ldp"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/stretchr/testify/require"
)

func TestCAMTCFamilyFromConfiguration(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			x := newMTCFamilyConfigurationFixture(t, driver)
			exerciseMTCFamilyConfiguredCA(t, x, driver, false)
		})
	}
}

// The same application path is exercised on local and shared nosql stores.
func exerciseMTCFamilyConfiguredCA(t *testing.T, x *mtcFamilyConfigurationFixture, driver string, shared bool) {
	t.Helper()
	instance, err := New(x.config, WithPassword([]byte("password")),
		WithLocalStoreInitialization(!shared), WithTLSConfig(&tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{x.identity},
		}))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, instance.Stop()) })
	require.NotNil(t, instance.mtc.familyLoops)
	require.Nil(t, instance.mtc.runtime)
	issuer, ok := acme.MTCOrderIssuerFromContext(instance.acmeSrv.BaseContext(nil))
	require.True(t, ok)
	require.Equal(t, x.config.MTC.ProvisionerID, issuer.ProvisionerID())
	for _, listener := range x.reserved {
		require.NoError(t, listener.Close())
	}
	x.reserved = nil
	finished, stop := runMTCFamilyConfiguredCA(t, instance)
	base := x.config.ACMEPublicURL + "/acme/mtc-test"
	client, err := NewACMEClient(base+"/directory", nil, WithTransport(x.public.Transport))
	require.NoError(t, err)
	store, ok := instance.acmeDB.(*acmeNoSQL.DB)
	require.True(t, ok)
	keyID, err := acme.KeyToID(client.Key)
	require.NoError(t, err)
	account, err := store.GetAccountByKeyID(t.Context(), keyID)
	require.NoError(t, err)
	_, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	rawCSR, err := x509.CreateCertificateRequest(rand.Reader,
		&x509.CertificateRequest{DNSNames: []string{"example.test"}}, key)
	require.NoError(t, err)
	csr, err := x509.ParseCertificateRequest(rawCSR)
	require.NoError(t, err)
	// Reuse only the ready-order data builder. All HTTP routes, stores,
	// supervision and listeners here belong to the configured CA itself.
	orders := &mtcFamilyACMEFixture{
		runtime:   &mtcFamilyRuntimeFixture{options: instance.mtc.options},
		store:     store,
		accountID: account.ID,
	}
	var first *acme.Order
	var firstDER, firstNote, firstV3 []byte
	for number := uint16(1); number <= 2; number++ {
		order := orders.readyOrder(t)
		wire, err := client.FetchMTCOrderContext(t.Context(), base+"/order/"+order.ID, 65536)
		require.NoError(t, err)
		require.NoError(t, client.FinalizeMTCOrderContext(t.Context(), wire.FinalizeURL, csr))
		waitMTCFamilyService(t, finished, func() bool {
			require.NoError(t, instance.MTCServiceError())
			fresh, err := store.GetOrder(t.Context(), order.ID)
			require.NoError(t, err)
			order = fresh
			return fresh.Status == acme.StatusValid
		})
		bundle, err := client.FetchMTCBundleContext(t.Context(), base+"/certificate/"+order.CertificateID, 65536)
		require.NoError(t, err)
		der := mtcFamilyBundleLeaf(t, bundle)
		trust := instance.mtc.options.Runtime.Trust
		trust.LogNumber, trust.Now, trust.Purpose = number, time.Now(), x509.ExtKeyUsageAny
		leaf, err := certificate.VerifyStandalone(der, trust)
		require.NoError(t, err)
		require.Equal(t, uint64(number)<<48, leaf.SerialNumber.Uint64())
		uris, err := ldp.ParseExtension(leaf, x.config.MTC.LDP.ExperimentalOID, 1, 512)
		require.NoError(t, err)
		require.Equal(t, []string{fmt.Sprintf("%s/%d/ldp", x.config.MTC.Public.PrefixURL, number)}, uris)
		var data []byte
		waitMTCFamilyService(t, finished, func() bool {
			require.NoError(t, instance.MTCServiceError())
			status, response, err := mtcFamilyHTTPRead(x.public, http.MethodGet, uris[0]+"?st=0&ed=1")
			require.NoError(t, err)
			data = response
			return status == http.StatusOK
		})
		verifyConfiguredMTCFamilyLDP(t, instance, number, data)
		waitMTCFamilyService(t, finished, func() bool {
			require.NoError(t, instance.MTCServiceError())
			status, response, err := mtcFamilyHTTPRead(x.public, http.MethodGet, uris[0]+"?v=3&st=0&ed=1")
			require.NoError(t, err)
			if status != http.StatusOK {
				return false
			}
			data = response
			return true
		})
		verifyPublishedV3(t, x.public, fmt.Sprintf("%s/%d/", x.config.MTC.Public.PrefixURL, number), data)
		if number == 1 {
			firstV3 = data
		}
		publicCheckpoint := fmt.Sprintf("%s/%d/checkpoint", x.config.MTC.Public.PrefixURL, number)
		status, note, err := mtcFamilyHTTPRead(x.public, http.MethodGet, publicCheckpoint)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, status)
		privateCheckpoint := fmt.Sprintf("https://%s/%d/checkpoint", x.config.MTC.Distribution.Address, number)
		status, privateNote, err := mtcFamilyHTTPRead(x.reader, http.MethodGet, privateCheckpoint)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, status)
		require.Equal(t, note, privateNote)
		if number == 1 {
			first, firstDER, firstNote = order, der, note
		}
	}
	status, crlDER, err := mtcFamilyHTTPRead(x.public, http.MethodGet, x.config.MTC.Public.CRLURL)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, status)
	crl, err := x509.ParseRevocationList(crlDER)
	require.NoError(t, err)
	issuerCert, err := x509.ParseCertificate(instance.mtc.options.CACertificateDER)
	require.NoError(t, err)
	require.NoError(t, crl.CheckSignatureFrom(issuerCert))
	privateURL := "https://" + x.config.MTC.Distribution.Address + "/1/checkpoint"
	_, _, err = mtcFamilyHTTPRead(x.public, http.MethodGet, privateURL)
	require.Error(t, err, "private listener accepted no client certificate")
	status, _, err = mtcFamilyHTTPRead(x.unlisted, http.MethodGet, privateURL)
	require.NoError(t, err)
	require.Equal(t, http.StatusForbidden, status)
	status, _, err = mtcFamilyHTTPRead(x.reader, http.MethodGet,
		"https://"+x.config.MTC.Distribution.Address+"/01/checkpoint")
	require.NoError(t, err)
	require.Equal(t, http.StatusNotFound, status)
	identity, current, err := instance.mtc.family.family.Current(t.Context())
	require.NoError(t, err)
	require.Equal(t, uint16(3), current)
	var previousOwner *CA
	if shared {
		previousOwner = instance
	}
	stop()
	if driver == "bbolt" {
		refuseChangedMTCFamilyConfiguration(t, x)
	}
	loaded, err := config.LoadConfiguration(x.configPath)
	require.NoError(t, err)
	reopened, err := New(loaded, WithPassword([]byte("password")), WithTLSConfig(&tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{x.identity},
	}))
	require.NoError(t, err)
	_, stopAgain := runMTCFamilyConfiguredCA(t, reopened)
	again, number, err := reopened.mtc.family.family.Current(t.Context())
	require.NoError(t, err)
	require.Equal(t, identity, again)
	require.Equal(t, current, number)
	status, note, err := mtcFamilyHTTPRead(x.public, http.MethodGet, x.config.MTC.Public.PrefixURL+"/1/checkpoint")
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, firstNote, note)
	status, restored, err := mtcFamilyHTTPRead(x.public, http.MethodGet, x.config.MTC.Public.PrefixURL+"/1/ldp?v=3&st=0&ed=1")
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, firstV3, restored)
	bundle, err := client.FetchMTCBundleContext(t.Context(), base+"/certificate/"+first.CertificateID, 65536)
	require.NoError(t, err)
	require.Equal(t, firstDER, mtcFamilyBundleLeaf(t, bundle))
	if shared {
		checkMTCSharedFamilyReadOnlyAfterLeaseLoss(t, x, previousOwner, reopened, client, base, first, firstDER, firstNote)
	}
	stopAgain()
}

func runMTCFamilyConfiguredCA(t *testing.T, instance *CA) (<-chan error, func()) {
	t.Helper()
	finished := make(chan error, 1)
	go func() { finished <- instance.Run() }()
	var once sync.Once
	stop := func() {
		once.Do(func() {
			require.NoError(t, instance.Stop())
			select {
			case err := <-finished:
				require.ErrorIs(t, err, http.ErrServerClosed)
			case <-time.After(300 * time.Second):
				t.Error("configured CA did not drain after Stop")
			}
		})
	}
	t.Cleanup(stop)
	for _, listener := range []<-chan struct{}{
		instance.srv.ServeReady(), instance.acmeSrv.ServeReady(),
		instance.mtcDistributionSrv.ServeReady(), instance.mtcPublicSrv.ServeReady(),
	} {
		select {
		case <-listener:
		case <-time.After(300 * time.Second):
			t.Fatal("configured CA listener did not start")
		}
	}
	waitMTCFamilyService(t, finished, func() bool { require.NoError(t, instance.MTCServiceError()); return instance.mtc.gate.active.Load() })
	return finished, stop
}

func verifyConfiguredMTCFamilyLDP(t *testing.T, instance *CA, number uint16, data []byte) {
	t.Helper()
	proof, err := ldp.ParseResponse(data, ldp.Limits{
		MaxResponseBytes:   64 << 10,
		MaxLandmarkBytes:   64 << 10,
		MaxCheckpointBytes: 64 << 10,
		MaxProofs:          1,
		MaxHashesPerProof:  96,
		MaxSignatures:      2,
	})
	require.NoError(t, err)
	opened, selected, err := instance.mtc.family.forNumber(t.Context(), number)
	require.NoError(t, err)
	defer func() { require.NoError(t, opened.Close()) }()
	root, err := opened.Journal.RangeHash(0, 1)
	require.NoError(t, err)
	require.NoError(t, ldp.VerifyChain(proof, merkle.Interval{
		Start: 0,
		End:   1,
	}, root))
	require.Len(t, proof.Checkpoint.Signatures, 2)
	for _, sig := range proof.Checkpoint.Signatures {
		name, err := certificate.Name(sig.ID)
		require.NoError(t, err)
		key := selected.Runtime.Trust.CAPublic
		if string(sig.ID) == string(selected.Runtime.Trust.MirrorID) {
			key = selected.Runtime.Trust.MirrorPublic
		} else {
			require.Equal(t, selected.Runtime.Trust.CAID, sig.ID)
		}
		require.NoError(t, cosign.Verify(key, cosign.Signature{
			Name:      name,
			Timestamp: sig.Timestamp,
			Bytes:     sig.Signature,
		}, opened.Issuer.Origin(), 0, 1, root))
	}
}

func refuseChangedMTCFamilyConfiguration(t *testing.T, x *mtcFamilyConfigurationFixture) {
	t.Helper()
	for _, change := range []func(*config.Config){
		func(c *config.Config) {
			c.MTC.LastLogNumber = 2
		},
		func(c *config.Config) {
			c.MTC.SigningKey = filepath.Join(t.TempDir(), "missing.pem")
		},
		func(c *config.Config) {
			c.MTC.Distribution.ServerName = "wrong.example.test"
		},
	} {
		cfg, err := config.LoadConfiguration(x.configPath)
		require.NoError(t, err)
		change(cfg)
		rejected, err := New(cfg, WithPassword([]byte("password")), WithTLSConfig(&tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{x.identity},
		}))
		if rejected != nil {
			require.NoError(t, rejected.Stop())
		}
		require.Error(t, err)
	}
}
