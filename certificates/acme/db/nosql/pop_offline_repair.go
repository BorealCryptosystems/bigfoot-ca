// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
	"go.step.sm/crypto/clock"
)

// RepairOfflinePoP applies exactly the diagnosis approved in this process.
// The caller must keep exclusive ownership of both opened databases from
// backup through final read-back; it must not run a CA listener. A signed
// result is recovered only with the same DER and a real authority callback.
func (db *DB) RepairOfflinePoP(ctx context.Context,
	authority *authoritydb.DB, orderID string,
	expected [sha256.Size]byte, expectedAction string, now time.Time,
	confirm func(context.Context, string, []*x509.Certificate) error,
) error {
	if db == nil || authority == nil || ctx == nil || ctx.Err() != nil ||
		orderID == "" || expected == [sha256.Size]byte{} ||
		now.IsZero() {
		return errors.New("invalid offline PoP repair request")
	}
	db.accountMu.Lock()
	db.popMu.Lock()
	if db.popStarted || db.popReady || db.popPoisoned ||
		len(db.popFinalizers) != 0 {
		db.popMu.Unlock()
		db.accountMu.Unlock()
		return errors.New("offline PoP repair requires a stopped CA")
	}
	if err := db.capturePoPSQLGeneration(); err != nil {
		db.popMu.Unlock()
		db.accountMu.Unlock()
		return err
	}
	diagnosis, err := db.diagnoseOfflinePoPLocked(ctx, authority,
		orderID, now)
	if err != nil || diagnosis.StateHash != expected ||
		diagnosis.Action != expectedAction ||
		expectedAction == "conserve" {
		db.clearPoPSQLGeneration()
		db.popMu.Unlock()
		db.accountMu.Unlock()
		return errors.New("offline PoP diagnosis changed or permits no repair")
	}
	if expectedAction == "recover-signed" {
		db.clearPoPSQLGeneration()
		db.popMu.Unlock()
		db.accountMu.Unlock()
		return db.recoverOfflineSigned(ctx, authority, diagnosis,
			confirm, now)
	}
	defer db.accountMu.Unlock()
	defer db.popMu.Unlock()
	defer db.clearPoPSQLGeneration()
	switch expectedAction {
	case "invalidate-reserved":
		err = db.invalidateOfflineReserved(ctx, diagnosis)
	case "publish-historical-incident":
		err = db.publishOfflineHistoricalIncident(ctx, authority, diagnosis)
	default:
		return errors.New("offline PoP repair action is unknown")
	}
	if err != nil {
		return err
	}
	updated, err := db.getPoPDBOrder(ctx, orderID)
	expectedStatus := acme.StatusInvalid
	if expectedAction == "publish-historical-incident" {
		expectedStatus = acme.StatusValid
	}
	if err != nil || updated.Status != expectedStatus {
		return errors.New("offline PoP repair read-back failed")
	}
	if _, err := db.readPoPTrace(orderID); !nosql.IsErrNotFound(err) {
		return errors.New("offline PoP repair retained its trace")
	}
	return nil
}

func (db *DB) invalidateOfflineReserved(ctx context.Context,
	diagnosis *OfflinePoPDiagnosis,
) error {
	order, err := db.getPoPDBOrder(ctx, diagnosis.OrderID)
	if err != nil || order.Status != acme.StatusProcessing {
		return errors.New("offline reserved order changed")
	}
	trace, err := db.readPoPTrace(order.ID)
	if err != nil || trace.Phase != popTraceReserved ||
		trace.Serial != "" || trace.DERHash != [sha256.Size]byte{} {
		return errors.New("offline reserved trace changed")
	}
	challenge, slot, err := db.activePoPChallenge(ctx, order)
	if err != nil || slot != trace.Slot ||
		challenge.Status != acme.StatusValid ||
		len(challenge.PoPVerifier) != 0 {
		return errors.New("offline reserved proof changed")
	}
	next := order.clone()
	next.Status = acme.StatusInvalid
	next.Error = acme.NewError(acme.ErrorOrderNotReadyType,
		"PoP issuance stopped before a signed certificate was recorded")
	return db.commitPoPTransitionWithExtra(slot, nil, nil,
		next, nil, true, order.ID)
}

func (db *DB) publishOfflineHistoricalIncident(ctx context.Context,
	authority *authoritydb.DB, diagnosis *OfflinePoPDiagnosis,
) error {
	trace, err := db.readPoPTrace(diagnosis.OrderID)
	if err != nil || trace.Phase != popTraceIncident ||
		trace.Serial != diagnosis.Serial ||
		trace.DERHash != diagnosis.DERHash ||
		!trace.Engaged {
		return errors.New("offline published incident changed")
	}
	if _, err := db.readPoPSlot(trace.Slot); !nosql.IsErrNotFound(err) {
		return errors.New("offline incident still has an active slot")
	}
	index, err := db.readPoPCapacityIndex()
	if err != nil {
		return err
	}
	member, ok := index.Members[diagnosis.OrderID]
	if !ok || !member.Incident || member.Active ||
		member.AccountID == "" {
		return errors.New("offline incident capacity index changed")
	}
	order, err := db.getPoPDBOrder(ctx, diagnosis.OrderID)
	if err != nil || order.Status != acme.StatusProcessing ||
		order.AccountID != member.AccountID ||
		order.AccountID != trace.AccountID ||
		order.ProvisionerID != trace.ProvisionerID {
		return errors.New("offline incident order changed")
	}
	chain, err := db.readPoPSignedChain(order.ID, trace, order)
	if err != nil || len(chain) < 2 {
		return errors.New("offline incident signed chain changed")
	}
	stored, err := authority.GetCertificate(trace.Serial)
	if err != nil || stored == nil ||
		!bytes.Equal(stored.Raw, chain[0].Raw) {
		return errors.New("offline incident authority certificate changed")
	}
	data, err := authority.GetCertificateData(trace.Serial)
	if err != nil || data == nil || data.Provisioner == nil ||
		data.Provisioner.ID != order.ProvisionerID {
		return errors.New("offline incident authority provenance changed")
	}
	revoked, err := authority.IsRevoked(trace.Serial)
	if err != nil || revoked {
		return errors.New("offline incident revocation state changed")
	}
	certificate := &acme.Certificate{
		ID:            "pop-" + order.ID,
		AccountID:     order.AccountID,
		OrderID:       order.ID,
		Leaf:          chain[0],
		Intermediates: chain[1:],
	}
	next := order.clone()
	next.Status = acme.StatusValid
	next.CertificateID = certificate.ID
	tx := new(database.Tx)
	if diagnosis.ACMEPublished {
		current, err := db.getPoPCertificate(ctx, certificate.ID)
		if err != nil || current == nil || current.Leaf == nil ||
			!bytes.Equal(current.Leaf.Raw, chain[0].Raw) ||
			len(current.Intermediates) != len(chain)-1 {
			return errors.New("offline incident published certificate changed")
		}
		for i, issuer := range current.Intermediates {
			if issuer == nil || !bytes.Equal(issuer.Raw, chain[i+1].Raw) {
				return errors.New("offline incident published chain changed")
			}
		}
	} else {
		intermediatePEM := make([]byte, 0)
		for _, issuer := range chain[1:] {
			intermediatePEM = append(intermediatePEM,
				pem.EncodeToMemory(&pem.Block{
					Type: "CERTIFICATE", Bytes: issuer.Raw,
				})...)
		}
		record := dbCert{
			ID:        certificate.ID,
			CreatedAt: clock.Now().UTC(),
			AccountID: order.AccountID,
			OrderID:   order.ID,
			Leaf: pem.EncodeToMemory(&pem.Block{
				Type: "CERTIFICATE", Bytes: chain[0].Raw,
			}),
			Intermediates: intermediatePEM,
		}
		encodedCert, err := json.Marshal(record)
		if err != nil {
			return err
		}
		encodedSerial, err := json.Marshal(dbSerial{
			Serial: trace.Serial, CertificateID: certificate.ID,
		})
		if err != nil {
			return err
		}
		tx.Cmp(certTable, []byte(certificate.ID), nil)
		tx.Cmp(certBySerialTable, []byte(trace.Serial), nil)
		tx.Set(certTable, []byte(certificate.ID), encodedCert)
		tx.Set(certBySerialTable, []byte(trace.Serial), encodedSerial)
	}
	if err := db.putPoPOrderTransitionTxWithContext(ctx, tx,
		next, certificate); err != nil {
		return err
	}
	tx.Del(popTraceTable, []byte(order.ID))
	tx.Del(popTraceDERTable, []byte(order.ID))
	return db.updatePoPAtomic(tx)
}

func (db *DB) recoverOfflineSigned(ctx context.Context,
	authority *authoritydb.DB, diagnosis *OfflinePoPDiagnosis,
	confirm func(context.Context, string, []*x509.Certificate) error,
	now time.Time,
) error {
	if confirm == nil {
		return errors.New("offline signed recovery requires authority confirmation")
	}
	trace, err := db.readPoPTrace(diagnosis.OrderID)
	if err != nil || trace.Serial != diagnosis.Serial ||
		trace.DERHash != diagnosis.DERHash {
		return errors.New("offline signed trace changed")
	}
	db.popMu.Lock()
	if db.popStarted || db.popReady || db.popPoisoned ||
		len(db.popFinalizers) != 0 {
		db.popMu.Unlock()
		return errors.New("offline PoP recovery lost exclusive state")
	}
	db.popReady = true
	db.popMu.Unlock()
	defer func() {
		db.popMu.Lock()
		db.popReady = false
		db.popMu.Unlock()
	}()
	verifiedConfirm := func(ctx context.Context, provisionerID string,
		chain []*x509.Certificate,
	) error {
		if err := confirm(ctx, provisionerID, chain); err != nil {
			return err
		}
		if len(chain) < 2 || chain[0] == nil ||
			chain[0].SerialNumber == nil {
			return errors.New("offline PoP authority returned an invalid chain")
		}
		stored, err := authority.GetCertificate(chain[0].SerialNumber.String())
		if err != nil || stored == nil ||
			!bytes.Equal(stored.Raw, chain[0].Raw) {
			return errors.New("offline PoP authority read-back differs")
		}
		data, err := authority.GetCertificateData(diagnosis.Serial)
		if err != nil || data == nil || data.Provisioner == nil ||
			data.Provisioner.ID != provisionerID {
			return errors.New("offline PoP authority provenance differs")
		}
		return nil
	}
	if err := db.RecoverSignedPoPBatch(ctx, now, trace.Slot, 1,
		verifiedConfirm); err != nil {
		return err
	}
	order, err := db.getPoPOrder(ctx, diagnosis.OrderID)
	if err != nil || order.Status != acme.StatusValid ||
		order.CertificateID != "pop-"+diagnosis.OrderID {
		return errors.New("offline PoP recovery did not publish the order")
	}
	certificate, err := db.getPoPCertificate(ctx, order.CertificateID)
	if err != nil || certificate.Leaf == nil ||
		certificate.Leaf.SerialNumber.String() != diagnosis.Serial {
		return errors.New("offline PoP recovery certificate read-back failed")
	}
	return nil
}
