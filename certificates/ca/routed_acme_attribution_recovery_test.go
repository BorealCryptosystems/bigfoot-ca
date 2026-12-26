// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	certdb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
)

func renameBoundProvisioner(t *testing.T, instance *CA, id, name string) {
	t.Helper()
	for _, entry := range instance.config.AuthorityConfig.Provisioners {
		if p, ok := entry.(*provisioner.ACME); ok && p.GetID() == id {
			p.ID = id
			p.Name = name
			return
		}
	}
	t.Fatal("configured provisioner not found")
}

// Name changes also change directory URLs. This test exercises the authorized
// SDK by stable provisioner identity, not compatibility of an obsolete URL.
func TestBoundACMEAttributionAfterRename(t *testing.T) {
	f := newPreparedACMEFixture(t, decision.Allow, decision.Allow)
	originalName := f.prov.GetName()
	f.interruptResult = errors.New("test cut after signing before journal")
	var exact acme.ClassicLocalSignedResult
	f.checkResult = func(result acme.ClassicLocalSignedResult) { exact = result }
	f.sign(t, true)
	f.reopen(t, func() { renameBoundProvisioner(t, f.instance, f.order.ProvisionerID, "renamed") })
	current, err := f.instance.auth.LoadProvisionerByID(f.order.ProvisionerID)
	require.NoError(t, err)
	require.Equal(t, "renamed", current.GetName())
	order, err := f.db.GetOrder(t.Context(), f.order.ID)
	require.NoError(t, err)
	require.NoError(t, order.ReconcileBoundFinalization(t.Context(), f.db, f.instance.auth, current.(*provisioner.ACME)))
	require.Equal(t, acme.StatusValid, order.Status)
	cert, err := f.db.GetCertificate(t.Context(), order.CertificateID)
	require.NoError(t, err)
	require.Equal(t, exact.ChainDER[0], cert.Leaf.Raw)
	data, err := f.instance.auth.GetDatabase().(*certdb.DB).GetCertificateData(cert.Leaf.SerialNumber.String())
	require.NoError(t, err)
	require.Equal(t, originalName, data.Provisioner.Name)
	require.Equal(t, f.order.ProvisionerID, data.Provisioner.ID)
}

func TestBoundPoPAttributionAfterRename(t *testing.T) {
	f := newBoundPoPFixture(t, mlkem.MLKEM768)
	originalName := f.order.PoP.ProvisionerName
	raw, _ := f.cut(t, "before-journal")
	f.restart(t, func() { renameBoundProvisioner(t, f.instance, f.order.ProvisionerID, "renamed") })
	current, err := f.instance.auth.LoadProvisionerByID(f.order.ProvisionerID)
	require.NoError(t, err)
	require.Equal(t, "renamed", current.GetName())
	// Startup recovery has already reconciled the durable result.
	order, err := f.db.GetOrder(t.Context(), f.order.ID)
	require.NoError(t, err)
	require.Equal(t, acme.StatusValid, order.Status)
	cert, err := f.db.GetCertificate(t.Context(), order.CertificateID)
	require.NoError(t, err)
	require.Equal(t, raw[0], cert.Leaf.Raw)
	data, err := f.instance.auth.GetDatabase().(*certdb.DB).GetCertificateData(cert.Leaf.SerialNumber.String())
	require.NoError(t, err)
	require.Equal(t, originalName, data.Provisioner.Name)
	require.Equal(t, f.order.ProvisionerID, data.Provisioner.ID)
}

func TestBoundPoPLongOriginalAttribution(t *testing.T) {
	f := newBoundPoPFixture(t, mlkem.MLKEM768)
	original := strings.Repeat("a", 3000)
	f.restart(t, func() { renameBoundProvisioner(t, f.instance, f.order.ProvisionerID, original) })
	raw, pinned := f.cut(t, "before-journal")
	require.Equal(t, original, pinned.AttributionName)
	f.restart(t, func() { renameBoundProvisioner(t, f.instance, f.order.ProvisionerID, "later-name") })
	order, err := f.db.GetOrder(t.Context(), f.order.ID)
	require.NoError(t, err)
	require.Equal(t, acme.StatusValid, order.Status)
	cert, err := f.db.GetCertificate(t.Context(), order.CertificateID)
	require.NoError(t, err)
	require.Equal(t, raw[0], cert.Leaf.Raw)
	data, err := f.instance.auth.GetDatabase().(*certdb.DB).GetCertificateData(cert.Leaf.SerialNumber.String())
	require.NoError(t, err)
	require.Equal(t, original, data.Provisioner.Name)
}

func TestBoundPoPAttributionTampering(t *testing.T) {
	f := newBoundPoPFixture(t, mlkem.MLKEM768)
	raw, pinned := f.cut(t, "before-journal")
	binding := authority.ACMEOrderBinding{
		Assignment:          *f.order.Assignment,
		OrderID:             f.order.ID,
		AccountID:           f.order.AccountID,
		ProvisionerID:       f.order.ProvisionerID,
		InitialPolicyDigest: sha256.Sum256(f.order.InitialPolicyJSON),
	}
	changed := pinned
	changed.AttributionName += "-forged"
	result, err := f.instance.auth.ObserveACMEKEMResult(t.Context(), binding, f.spki, changed)
	require.ErrorIs(t, err, registry.ErrConflict)
	require.Nil(t, result)
	changed.AttributionName = ""
	result, err = f.instance.auth.ObserveACMEKEMResult(t.Context(), binding, f.spki, changed)
	require.ErrorIs(t, err, registry.ErrInvalid)
	require.Nil(t, result)
	result, err = f.instance.auth.ObserveACMEKEMResult(t.Context(), binding, f.spki, pinned)
	require.NoError(t, err)
	require.Equal(t, raw, result.Chain())
	require.Error(t, f.instance.auth.ConfirmACMEKEMStored(t.Context(), binding, f.spki, changed, result))
	f.restart(t)
	order, err := f.db.GetOrder(t.Context(), f.order.ID)
	require.NoError(t, err)
	require.Equal(t, acme.StatusValid, order.Status)
}

func TestBoundPoPCorruptAttributionBatch(t *testing.T) {
	f := newBoundPoPFixture(t, mlkem.MLKEM768)
	raw, pinned := f.cut(t, "before-journal")
	owner := f.instance.auth.GetDatabase().(*certdb.DB)
	table, key := []byte("acme_pop_trace"), []byte(f.order.ID)
	original, err := owner.Get(table, key)
	require.NoError(t, err)
	name, err := json.Marshal(pinned.AttributionName)
	require.NoError(t, err)
	needle := append([]byte(`"attributionName":`), name...)
	changed := bytes.Replace(original, needle, []byte(`"attributionName":"forged"`), 1)
	require.NotEqual(t, original, changed)
	require.NoError(t, owner.Set(table, key, changed))
	err = f.db.RecoverBoundPoPBatch(t.Context(), 0, 8, f.instance.auth)
	require.ErrorIs(t, err, registry.ErrConflict)
	require.NotErrorIs(t, err, authority.ErrACMEResultWithheld)
	order, err := f.db.GetOrder(t.Context(), f.order.ID)
	require.NoError(t, err)
	require.Equal(t, acme.StatusProcessing, order.Status)
	require.Empty(t, order.CertificateID)
	require.NoError(t, owner.Set(table, key, original))
	require.NoError(t, f.db.RecoverBoundPoPBatch(t.Context(), 0, 8, f.instance.auth))
	order, err = f.db.GetOrder(t.Context(), f.order.ID)
	require.NoError(t, err)
	cert, err := f.db.GetCertificate(t.Context(), order.CertificateID)
	require.NoError(t, err)
	require.Equal(t, raw[0], cert.Leaf.Raw)
}
