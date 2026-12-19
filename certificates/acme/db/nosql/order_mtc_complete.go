// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

// CompleteMTCOrder links an already validated and AuthDB-registered MTC DER
// to an embedded-store ACME order. SQL requires RecoverIssuedMTCOrder so the
// exact completed persistence effect is compared in the order transaction.
// The deterministic certificate ID lets an embedded retry repair a partial
// ACME write without creating another certificate or journal entry.
func (db *DB) CompleteMTCOrder(ctx context.Context, orderID, accountID,
	provisionerID string, binding acme.MTCOrderBinding,
	certificate *acme.Certificate,
) (*acme.Order, error) {
	if db != nil && db.sqlShared {
		return nil, acme.NewErrorISE("SQL MTC completion requires its exact persistence effect")
	}
	db.orderMu.Lock()
	defer db.orderMu.Unlock()
	if ctx == nil || ctx.Err() != nil || !binding.Valid() ||
		orderID == "" || accountID == "" || provisionerID == "" ||
		certificate == nil || certificate.Leaf == nil ||
		certificate.Leaf.SerialNumber == nil || len(certificate.Leaf.Raw) == 0 ||
		certificate.AccountID != accountID || certificate.OrderID != orderID {
		return nil, acme.NewError(acme.ErrorMalformedType,
			"invalid MTC order completion")
	}
	old, err := db.getDBOrder(ctx, orderID)
	if err != nil {
		return nil, err
	}
	if old.AccountID != accountID || old.ProvisionerID != provisionerID {
		return nil, acme.NewError(acme.ErrorUnauthorizedType,
			"account or provisioner does not own order")
	}
	if old.MTC == nil || !old.MTC.Valid() || *old.MTC != binding {
		return nil, acme.NewError(acme.ErrorOrderNotReadyType,
			"order has a different MTC request")
	}
	certificateID := "mtc-" + orderID
	if old.Status == acme.StatusValid && old.CertificateID == certificateID {
		if err := db.ensureMTCCertificate(ctx, certificateID, certificate); err != nil {
			return nil, err
		}
		return db.GetOrder(ctx, orderID)
	}
	if old.Status != acme.StatusProcessing || old.CertificateID != "" {
		return nil, acme.NewError(acme.ErrorOrderNotReadyType,
			"order is not processing MTC issuance")
	}
	if len(old.stateRaw) == 0 {
		return nil, acme.NewErrorISE("MTC order has no valid v3 state")
	}
	if err := db.ensureMTCCertificate(ctx, certificateID, certificate); err != nil {
		return nil, err
	}
	nu := old.clone()
	nu.Status = acme.StatusValid
	nu.CertificateID = certificateID
	if err := db.setOrderV3RetentionFromCertificate(nu, certificate); err != nil {
		return nil, err
	}
	tx := new(database.Tx)
	if err := db.transitionOrderV3Tx(tx, old, nu); err != nil {
		return nil, err
	}
	err = db.db.Update(tx)
	if err != nil {
		latest, readErr := db.getDBOrder(ctx, orderID)
		if readErr != nil || latest.Status != acme.StatusValid ||
			latest.CertificateID != certificateID || latest.MTC == nil ||
			*latest.MTC != binding {
			return nil, err
		}
	}
	return db.GetOrder(ctx, orderID)
}

func (db *DB) ensureMTCCertificate(ctx context.Context, id string,
	certificate *acme.Certificate,
) error {
	leaf := pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: certificate.Leaf.Raw,
	})
	var intermediates []byte
	for _, item := range certificate.Intermediates {
		if item == nil || len(item.Raw) == 0 {
			return acme.NewError(acme.ErrorMalformedType,
				"invalid MTC certificate chain")
		}
		intermediates = append(intermediates, pem.EncodeToMemory(&pem.Block{
			Type: "CERTIFICATE", Bytes: item.Raw,
		})...)
	}
	value := &dbCert{
		ID: id, AccountID: certificate.AccountID, OrderID: certificate.OrderID,
		Leaf: leaf, Intermediates: intermediates, CreatedAt: time.Now().UTC(),
	}
	getter, ok := db.db.(boundedPointGetter)
	if !ok {
		return errors.New("bounded MTC certificate reads are unavailable")
	}
	prior, err := getter.GetBounded(certTable, []byte(id),
		maxClassicSQLCertificateRecordBytes)
	if nosql.IsErrNotFound(err) {
		if err := db.save(ctx, id, value, nil, "MTC certificate", certTable); err != nil {
			prior, err = getter.GetBounded(certTable, []byte(id),
				maxClassicSQLCertificateRecordBytes)
			if err != nil {
				return err
			}
		}
	} else if err != nil {
		return err
	}
	if prior != nil {
		var stored dbCert
		if err := json.Unmarshal(prior, &stored); err != nil ||
			stored.ID != id || stored.AccountID != value.AccountID ||
			stored.OrderID != value.OrderID ||
			!bytes.Equal(stored.Leaf, value.Leaf) ||
			!bytes.Equal(stored.Intermediates, value.Intermediates) {
			return acme.NewErrorISE("MTC certificate ID contains different DER")
		}
	}
	serial := certificate.Leaf.SerialNumber.String()
	index := &dbSerial{Serial: serial, CertificateID: id}
	prior, err = getter.GetBounded(certBySerialTable, []byte(serial),
		classicOwnerRecordLimit)
	if nosql.IsErrNotFound(err) {
		if err := db.save(ctx, serial, index, nil, "MTC serial", certBySerialTable); err != nil {
			prior, err = getter.GetBounded(certBySerialTable,
				[]byte(serial), classicOwnerRecordLimit)
			if err != nil {
				return err
			}
		}
	} else if err != nil {
		return err
	}
	if prior != nil {
		var stored dbSerial
		if err := json.Unmarshal(prior, &stored); err != nil ||
			stored.Serial != serial || stored.CertificateID != id {
			return acme.NewErrorISE("MTC serial belongs to another certificate")
		}
	}
	return nil
}
