// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc"
	"github.com/stretchr/testify/require"
)

func configureMTCFamilyTestCRL(t *testing.T, x *mtcFamilyRuntimeFixture, cfg *config.Config) {
	t.Helper()
	name, err := certificate.IssuerName(x.options.Runtime.Trust.CAID)
	require.NoError(t, err)
	capability, err := certificate.EncodeMTCACapabilityRange(1, 3, 1)
	require.NoError(t, err)
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(42), RawSubject: name,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage:     x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SubjectKeyId: []byte{1},
		ExtraExtensions: []pkix.Extension{{
			Id: mtc.CertificationAuthoritySHA256OID(), Critical: true, Value: capability,
		}},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template,
		x.options.Runtime.Signer.Public(), x.options.Runtime.Signer)
	require.NoError(t, err)
	_, err = certificate.ValidateRevocationIssuer(der, x.options.Runtime.Trust.CAID,
		x.options.Runtime.Trust.CAPublic)
	require.NoError(t, err)
	x.selector.base.CACertificateDER = der
	x.selector.base.Runtime.Trust.MaxCRLBytes = 64 << 10
	x.selector.base.Runtime.Trust.MaxCRLEntries = 2
	cfg.CRL = &config.CRLConfig{
		Enabled: true, GenerateOnRevoke: true,
		CacheDuration: &provisioner.Duration{Duration: time.Minute},
	}
}

func TestMTCFamilyACMECRL(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			x := newMTCFamilyACMEFixtureConfigured(t, driver, true)
			ctx := t.Context()
			ca, err := x509.ParseCertificate(x.runtime.selector.base.CACertificateDER)
			require.NoError(t, err)
			var serials []uint64
			var lastNumber int64 = -1
			var lastDER []byte
			for number := uint16(1); number <= 3; number++ {
				order := x.readyOrder(t)
				wire, err := x.client.FetchMTCOrderContext(ctx, x.baseURL+"/order/"+order.ID, 65536)
				require.NoError(t, err)
				require.NoError(t, x.client.FinalizeMTCOrderContext(ctx, wire.FinalizeURL, x.csr))
				pending, err := x.store.GetOrder(ctx, order.ID)
				require.NoError(t, err)
				selected, options, err := x.runtime.selector.forOrigin(ctx, pending.MTC.Origin)
				require.NoError(t, err)
				_, err = selected.Worker.Step(ctx)
				require.NoError(t, err)
				completion, err := acme.NewMTCCompletionService(x.store, x.auth, selected.Issuer, 2)
				require.NoError(t, err)
				count, err := completion.Step(ctx)
				require.NoError(t, err)
				require.Equal(t, 1, count)
				valid, err := x.store.GetOrder(ctx, order.ID)
				require.NoError(t, err)
				stored, err := x.store.GetCertificate(ctx, valid.CertificateID)
				require.NoError(t, err)
				serials = append(serials, stored.Leaf.SerialNumber.Uint64())
				origin, err := selected.Issuer.CRLOrigin(ctx)
				require.NoError(t, err)
				firstOrigin, err := certificate.LogOrigin(x.runtime.options.Runtime.Trust.CAID, 1)
				require.NoError(t, err)
				require.Equal(t, firstOrigin, origin)
				for _, serial := range serials {
					included, err := selected.Issuer.ContainsCRLSerial(ctx, serial)
					require.NoError(t, err)
					require.True(t, included)
					exact, err := selected.Issuer.ContainsCompletedSerial(serial)
					require.NoError(t, err)
					require.Equal(t, uint16(serial>>48) == number, exact,
						"CRL scope must not widen exact issuance authorization")
				}
				for _, serial := range []uint64{0, 4 << 48, uint64(number)<<48 | 1} {
					included, err := selected.Issuer.ContainsCRLSerial(ctx, serial)
					require.NoError(t, err)
					require.False(t, included)
				}
				canceled, cancel := context.WithCancel(ctx)
				cancel()
				_, err = selected.Issuer.CRLOrigin(canceled)
				require.ErrorIs(t, err, context.Canceled)
				_, err = selected.Issuer.ContainsCRLSerial(canceled, serials[0])
				require.ErrorIs(t, err, context.Canceled)
				err = x.client.RevokeMTCCertificateContext(ctx, stored.Leaf.Raw, nil)
				if number < 3 {
					require.NoError(t, err, "revocation in journal %d", number)
				} else {
					require.Error(t, err, "the two-entry limit applies to the entire family")
				}
				revoked, err := x.auth.IsRevoked(stored.Leaf.SerialNumber.String())
				require.NoError(t, err)
				require.True(t, revoked, "durable revocation is retained even if publication fails")
				info, err := x.runtime.owner.ReadMTCCRLForGeneration()
				require.NoError(t, err)
				if number == 3 {
					require.Equal(t, lastNumber, info.Number)
					require.Equal(t, lastDER, info.DER, "failed publication must preserve the last CRL")
				} else {
					require.Equal(t, lastNumber+1, info.Number)
					list, err := x509.ParseRevocationList(info.DER)
					require.NoError(t, err)
					require.NoError(t, list.CheckSignatureFrom(ca))
					var actual []uint64
					for _, entry := range list.RevokedCertificateEntries {
						actual = append(actual, entry.SerialNumber.Uint64())
					}
					require.ElementsMatch(t, serials, actual, "older logs remain in the same CRL")
					lastNumber, lastDER = info.Number, info.DER
				}
				if number < 3 {
					_, err = x.runtime.selector.family.Rotate(ctx, number, x.runtime.views,
						options.Runtime.Trust.CAPublic, options.Runtime.Trust.MirrorID, options.Runtime.Trust.MirrorPublic)
					require.NoError(t, err)
				}
				require.NoError(t, selected.Close())
			}
		})
	}
}
