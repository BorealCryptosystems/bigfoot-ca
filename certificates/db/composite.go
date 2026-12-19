package db

import (
	"encoding/asn1"
	"encoding/json"
	"errors"
	"math/big"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

// CompositeCertificateStorer is the local database extension for the exact
// composite DER. A CAS without this extension cannot register issuance.
type CompositeCertificateStorer interface {
	StoreCompositeCertificateChain(provisioner.Interface, ...*composite.Certificate) error
	StoreRenewedCompositeCertificate(*composite.Certificate, ...*composite.Certificate) error
	GetCompositeCertificate(string, composite.Profile, composite.DERLimits) (*composite.Certificate, error)
}

func compositeCertificateSerial(certificate *composite.Certificate) (string, error) {
	if certificate == nil {
		return "", errors.New("composite certificate is absent")
	}
	var serial *big.Int
	rest, err := asn1.Unmarshal(certificate.SerialDER(), &serial)
	if err != nil || len(rest) != 0 || serial == nil || serial.Sign() <= 0 {
		return "", errors.New("invalid composite certificate serial")
	}
	return serial.String(), nil
}

// StoreCompositeCertificateChain writes the same Step-CA tables as the
// classical path, using the signed composite leaf DER without conversion.
func (db *DB) StoreCompositeCertificateChain(p provisioner.Interface, chain ...*composite.Certificate) error {
	if db == nil || db.DB == nil || len(chain) == 0 {
		return errors.New("composite issuance database or chain is absent")
	}
	serial, err := compositeCertificateSerial(chain[0])
	if err != nil {
		return err
	}
	data := &CertificateData{}
	if p != nil {
		data.Provisioner = &ProvisionerData{
			ID: p.GetID(), Name: p.GetName(), Type: p.GetType().String(),
		}
		if ra, ok := p.(raProvisioner); ok {
			data.RaInfo = ra.RAInfo()
		}
	}
	encoded, err := json.Marshal(data)
	if err != nil {
		return err
	}
	tx := new(database.Tx)
	tx.Cmp(certsTable, []byte(serial), nil)
	tx.Cmp(certsDataTable, []byte(serial), nil)
	tx.Set(certsTable, []byte(serial), chain[0].RawDER())
	tx.Set(certsDataTable, []byte(serial), encoded)
	return db.Update(tx)
}

// StoreRenewedCompositeCertificate retains the old certificate's Step-CA
// provisioner data when present, matching the existing renewal behavior.
func (db *DB) StoreRenewedCompositeCertificate(old *composite.Certificate, chain ...*composite.Certificate) error {
	if db == nil || db.DB == nil || len(chain) == 0 {
		return errors.New("composite renewal database or chain is absent")
	}
	oldSerial, err := compositeCertificateSerial(old)
	if err != nil {
		return err
	}
	newSerial, err := compositeCertificateSerial(chain[0])
	if err != nil {
		return err
	}
	var oldData []byte
	if data, err := db.Get(certsDataTable, []byte(oldSerial)); err == nil {
		oldData = data
	} else if !nosql.IsErrNotFound(err) {
		return err
	}
	tx := new(database.Tx)
	tx.Cmp(certsTable, []byte(newSerial), nil)
	tx.Cmp(certsDataTable, []byte(newSerial), nil)
	tx.Set(certsTable, []byte(newSerial), chain[0].RawDER())
	if oldData != nil {
		tx.Set(certsDataTable, []byte(newSerial), oldData)
	}
	return db.Update(tx)
}

// GetCompositeCertificate reparses exact stored DER for the selected profile.
// It does not establish issuer trust or verify the signature.
func (db *DB) GetCompositeCertificate(serial string, profile composite.Profile, limits composite.DERLimits) (*composite.Certificate, error) {
	if db == nil || db.DB == nil || serial == "" {
		return nil, errors.New("composite certificate lookup is invalid")
	}
	der, err := db.Get(certsTable, []byte(serial))
	if err != nil {
		return nil, err
	}
	certificate, err := composite.ParseCertificate(der, limits)
	if err != nil || certificate.Profile() != profile {
		return nil, errors.New("stored composite certificate profile is invalid")
	}
	storedSerial, err := compositeCertificateSerial(certificate)
	if err != nil || storedSerial != serial {
		return nil, errors.New("stored composite certificate serial is invalid")
	}
	return certificate, nil
}
