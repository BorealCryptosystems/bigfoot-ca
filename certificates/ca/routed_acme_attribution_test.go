// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmedb "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	certdb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
)

func changedACMEAttribution(t *testing.T, original []byte) []byte {
	t.Helper()
	var data certdb.CertificateData
	require.NoError(t, json.Unmarshal(original, &data))
	data.Provisioner.Name += "-changed"
	raw, err := json.Marshal(data)
	require.NoError(t, err)
	require.NoError(t, acme.ValidateClassicSQLCertificateData(raw, data.Provisioner.ID))
	return raw
}

func TestACMELocalIntentAttribution(t *testing.T) {
	f := newPreparedACMEFixture(t, decision.Allow, decision.Allow)
	prepared, err := f.instance.auth.PrepareACMEIssuer(t.Context(), f.binding, f.order.InitialPolicyJSON)
	require.NoError(t, err)
	original := prepared.CertificateData()
	copy := prepared.CertificateData()
	copy[0] ^= 1
	require.Equal(t, original, prepared.CertificateData())
	var absent *authority.PreparedACMEIssuer
	require.Nil(t, absent.CertificateData())
	serial, err := acmedb.NewClassicLocalSerial()
	require.NoError(t, err)
	intent := acme.ClassicLocalFinalizationIntent{
		Assignment: f.order.Assignment,
		OrderID:    f.order.ID, AccountID: f.order.AccountID, ProvisionerID: f.order.ProvisionerID,
		CSR:    acme.RoutedSignatureCSR{DER: f.csr.Raw},
		Serial: serial, IssuerFingerprint: prepared.IssuerFingerprint(),
	}
	for _, raw := range [][]byte{
		nil,
		[]byte("{}"),
		[]byte("not JSON"),
		append(bytes.Clone(original[:len(original)-1]), []byte(",\"secret\":\"forbidden-field\"}")...),
		bytes.Replace(original, []byte(f.order.ProvisionerID), []byte("foreign-provisioner"), 1),
		bytes.Repeat([]byte(" "), 4097),
	} {
		intent.CertificateDataJSON = raw
		_, _, err := f.db.ReserveClassicLocalFinalization(t.Context(), intent)
		require.Error(t, err)
	}
	unchanged, err := f.db.GetOrder(t.Context(), f.order.ID)
	require.NoError(t, err)
	require.Equal(t, f.order, unchanged)
	intent.CertificateDataJSON = bytes.Clone(original)
	_, digest, err := f.db.ReserveClassicLocalFinalization(t.Context(), intent)
	require.NoError(t, err)
	intent.CertificateDataJSON = changedACMEAttribution(t, original)
	require.Error(t, f.db.BeginClassicLocalSigning(t.Context(), intent, digest))
	intent.CertificateDataJSON = original
	require.NoError(t, f.db.BeginClassicLocalSigning(t.Context(), intent, digest))
	require.Error(t, f.db.BeginClassicLocalSigning(t.Context(), intent, digest))
}

func TestACMELocalResultRetainsIntentAttribution(t *testing.T) {
	f := newPreparedACMEFixture(t, decision.Allow, decision.Allow)
	checked := 0
	f.checkResult = func(input acme.ClassicLocalSignedResult) {
		checked++
		withoutProof := input
		withoutProof.RegistryResult = nil
		require.Error(t, f.db.RecordClassicLocalSignedResult(t.Context(), withoutProof))
		input.CertificateDataJSON = changedACMEAttribution(t, input.CertificateDataJSON)
		require.Error(t, f.db.RecordClassicLocalSignedResult(t.Context(), input))
		_, err := f.db.GetClassicLocalSignedResult(t.Context(), f.order.ID)
		require.Error(t, err)
	}
	f.sign(t, true)
	require.Equal(t, 1, checked)
	result, err := f.db.GetClassicLocalSignedResult(t.Context(), f.order.ID)
	require.NoError(t, err)
	prepared, err := f.instance.auth.PrepareACMEIssuer(t.Context(), f.binding, f.order.InitialPolicyJSON)
	require.NoError(t, err)
	require.Equal(t, prepared.CertificateData(), result.CertificateDataJSON)
}
