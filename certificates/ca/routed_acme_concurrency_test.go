// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"sync"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
	"github.com/stretchr/testify/require"
)

func TestBoundACMEConcurrentFinalize(t *testing.T) {
	for _, engine := range []string{"bbolt", "badgerv1", "badgerv2"} {
		for _, subject := range []string{"ECDSA", "SLH-DSA", "PoP"} {
			t.Run(engine+"/"+subject, func(t *testing.T) {
				if subject == "PoP" {
					f := newPoPBackendFixture(t, mlkem.MLKEM768, true, engine)
					order, err := f.client.GetOrderContext(t.Context(), f.location)
					require.NoError(t, err)
					raceACMEFinalization(t, func() error {
						return f.client.FinalizePoPOrderContext(t.Context(), order.FinalizeURL)
					})
					stored, err := f.db.GetOrder(t.Context(), f.order.ID)
					require.NoError(t, err)
					require.Equal(t, acme.StatusValid, stored.Status)
					cert, err := f.db.GetCertificate(t.Context(), stored.CertificateID)
					require.NoError(t, err)
					require.Equal(t, f.spki, cert.Leaf.RawSubjectPublicKeyInfo)
					require.NoError(t, composite.CheckKEMIssuer(cert.Leaf, cert.Intermediates[0]))
					singleACMEReceipt(t, f.issuer, stored, cert.Leaf)
					return
				}
				subjects := []decision.Algorithm{{Name: "ECDSA", Curve: "P-256"}}
				var csrDER []byte
				if subject == "SLH-DSA" {
					profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128f, slhdsa.Pure)
					require.NoError(t, err)
					key, err := slhdsa.GenerateKey(rand.Reader, profile)
					require.NoError(t, err)
					csrDER, err = composite.CreateSLHCertificateRequest(
						&x509.CertificateRequest{DNSNames: []string{"order.example.test"}}, key,
						composite.DERLimits{MaxBytes: composite.MaxTransportChainDERBytes, MaxDepth: 32, MaxElements: 10000})
					require.NoError(t, err)
					subjects = []decision.Algorithm{{Name: profile.String()}}
				}
				f := newPreparedACMEBackendFixture(t, decision.Allow, decision.Allow, nil, engine, subjects...)
				csr := f.csr
				if len(csrDER) != 0 {
					var err error
					request, err := casapi.ParseSignatureRequest(csrDER, composite.DERLimits{MaxBytes: composite.MaxTransportChainDERBytes, MaxDepth: 32, MaxElements: 10000})
					require.NoError(t, err)
					csr, err = request.SignatureProjection()
					require.NoError(t, err)
				}
				ready, err := f.public.client.GetOrderContext(t.Context(), f.public.location)
				require.NoError(t, err)
				success := collectACMEFinalizationRace(t, func() error {
					return f.public.client.FinalizeOrderContext(t.Context(), ready.FinalizeURL, csr)
				})
				stored, err := f.db.GetOrder(t.Context(), f.order.ID)
				require.NoError(t, err)
				if success == 0 {
					// A processing observer may win the existing abandonment
					// CAS before the producer claims its one-use departure.
					assertACMERaceAbandoned(t, &f, stored, csr, ready.FinalizeURL)
					return
				}
				require.Equal(t, acme.StatusValid, stored.Status)
				cert, err := f.db.GetCertificate(t.Context(), stored.CertificateID)
				require.NoError(t, err)
				require.Equal(t, csr.RawSubjectPublicKeyInfo, cert.Leaf.RawSubjectPublicKeyInfo)
				require.NoError(t, composite.CheckMixedIssuer(cert.Leaf.Raw, cert.Intermediates[0].Raw,
					composite.DERLimits{MaxBytes: composite.MaxTransportChainDERBytes, MaxDepth: 32, MaxElements: 10000}))
				singleACMEReceipt(t, f.issuer, stored, cert.Leaf)
			})
		}
	}
}

func raceACMEFinalization(t *testing.T, finalize func() error) {
	t.Helper()
	require.Positive(t, collectACMEFinalizationRace(t, finalize))
}

func collectACMEFinalizationRace(t *testing.T, finalize func() error) int {
	t.Helper()
	const attempts = 8
	start := make(chan struct{})
	results := make(chan error, attempts)
	var pending sync.WaitGroup
	for i := 0; i < attempts; i++ {
		pending.Add(1)
		go func() {
			defer pending.Done()
			<-start
			results <- finalize()
		}()
	}
	close(start)
	pending.Wait()
	close(results)
	success := 0
	for err := range results {
		if err == nil {
			success++
			continue
		}
		t.Logf("finalization refusal: %T %v", err, err)
		var generic *GenericACMEProblemError
		var native *acme.Error
		if errors.As(err, &generic) {
			require.Equal(t, 400, generic.HTTPStatus)
			require.Equal(t, "urn:ietf:params:acme:error:orderNotReady", generic.Type)
		} else if errors.As(err, &native) {
			// Native client errors do not retain the HTTP status field.
			// The mutation decoder already classifies 5xx as uncertain.
			require.Equal(t, "urn:ietf:params:acme:error:orderNotReady", native.Type)
		} else {
			t.Errorf("concurrent finalize lost its refusal diagnostic: %T %v", err, err)
		}
	}
	return success
}

func singleACMEReceipt(t *testing.T, f issuerListenerFixture, order *acme.Order, leaf *x509.Certificate) {
	t.Helper()
	ids, _, err := f.store.Entries(registry.ByAccount(sha256.Sum256([]byte(order.AccountID))), 0, 10)
	require.NoError(t, err)
	require.Len(t, ids, 1)
	recorded, err := f.store.ByIntent(registry.ACME, sha256.Sum256([]byte(order.ID)), sha256.Sum256([]byte(order.AccountID)))
	require.NoError(t, err)
	require.Equal(t, leaf.SerialNumber.String(), recorded.Request.Serial)
	receipt, err := f.store.Receipt(recorded.ID)
	require.NoError(t, err)
	require.Equal(t, leaf.Raw, receipt.Leaf)
}

// The SDK exercises the same real components while retaining private causes.
func TestBoundACMEConcurrentSDK(t *testing.T) {
	f := newPreparedACMEFixture(t, decision.Allow, decision.Allow)
	request, err := casapi.ParseSignatureRequest(f.csr.Raw, composite.DERLimits{
		MaxBytes: composite.MaxTransportChainDERBytes, MaxDepth: 32, MaxElements: 10000,
	})
	require.NoError(t, err)
	raceACMEFinalization(t, func() error {
		order, err := f.db.GetOrder(t.Context(), f.order.ID)
		if err != nil {
			return err
		}
		return order.FinalizeBound(t.Context(), f.db, request, f.instance.auth, f.prov)
	})
	stored, err := f.db.GetOrder(t.Context(), f.order.ID)
	require.NoError(t, err)
	require.Equal(t, acme.StatusValid, stored.Status)
	cert, err := f.db.GetCertificate(t.Context(), stored.CertificateID)
	require.NoError(t, err)
	singleACMEReceipt(t, f.issuer, stored, cert.Leaf)
}

func TestBoundACMECompletedDuringRead(t *testing.T) {
	f := newPreparedACMEFixture(t, decision.Allow, decision.Allow)
	var processing *acme.Order
	f.checkResult = func(acme.ClassicLocalSignedResult) {
		var err error
		processing, err = f.db.GetOrder(t.Context(), f.order.ID)
		require.NoError(t, err)
		require.Equal(t, acme.StatusProcessing, processing.Status)
	}
	f.sign(t, true)
	request, err := casapi.ParseSignatureRequest(f.csr.Raw, composite.DERLimits{
		MaxBytes: composite.MaxTransportChainDERBytes, MaxDepth: 32, MaxElements: 10000,
	})
	require.NoError(t, err)
	require.NoError(t, processing.FinalizeBound(t.Context(), f.db, request, f.instance.auth, f.prov))
	require.Equal(t, acme.StatusValid, processing.Status)
	require.Equal(t, f.order.CertificateID, processing.CertificateID)
}
