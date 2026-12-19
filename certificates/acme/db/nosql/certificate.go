package nosql

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/pkg/errors"
	"github.com/smallstep/nosql"
)

type dbCert struct {
	ID            string    `json:"id"`
	CreatedAt     time.Time `json:"createdAt"`
	AccountID     string    `json:"accountID"`
	OrderID       string    `json:"orderID"`
	Leaf          []byte    `json:"leaf"`
	Intermediates []byte    `json:"intermediates"`
}

type dbSerial struct {
	Serial        string `json:"serial"`
	CertificateID string `json:"certificateID"`
}

// CreateCertificate creates and stores an ACME certificate type.
func (db *DB) CreateCertificate(ctx context.Context, cert *acme.Certificate) error {
	if db == nil || db.db == nil || ctx == nil || ctx.Err() != nil ||
		cert == nil {
		return errors.New("invalid ACME certificate")
	}
	active, err := db.orderV3Active()
	if err != nil {
		return err
	}
	if active {
		return errors.New("ACME v3 certificates require finalization publication")
	}
	cert.ID, err = randID()
	if err != nil {
		return err
	}
	dbch, serial, err := certificateRecord(cert)
	if err != nil {
		return err
	}
	if db.sqlShared {
		return db.createSQLCertificate(ctx, dbch, serial)
	}
	err = db.save(ctx, cert.ID, dbch, nil, "certificate", certTable)
	if err != nil {
		return err
	}
	return db.save(ctx, serial, &dbSerial{
		Serial: serial, CertificateID: cert.ID,
	}, nil, "serial", certBySerialTable)
}

func certificateRecord(cert *acme.Certificate) (*dbCert, string, error) {
	if cert == nil || cert.Leaf == nil || cert.Leaf.SerialNumber == nil ||
		cert.ID == "" || len(cert.Leaf.Raw) == 0 {
		return nil, "", errors.New("invalid ACME certificate")
	}
	leaf := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: cert.Leaf.Raw,
	})
	var intermediates []byte
	for _, cert := range cert.Intermediates {
		intermediates = append(intermediates, pem.EncodeToMemory(&pem.Block{
			Type:  "CERTIFICATE",
			Bytes: cert.Raw,
		})...)
	}

	dbch := &dbCert{
		ID:            cert.ID,
		AccountID:     cert.AccountID,
		OrderID:       cert.OrderID,
		Leaf:          leaf,
		Intermediates: intermediates,
		CreatedAt:     time.Now().UTC(),
	}
	return dbch, cert.Leaf.SerialNumber.String(), nil
}

// GetCertificate retrieves and unmarshals an ACME certificate type from the
// datastore.
func (db *DB) GetCertificate(ctx context.Context, id string) (*acme.Certificate, error) {
	if db == nil || db.db == nil || ctx == nil || ctx.Err() != nil ||
		!validAccountOrderID(id) {
		return nil, errors.New("invalid ACME certificate read")
	}
	getter, ok := db.db.(boundedPointGetter)
	if !ok {
		return nil, errors.New("bounded ACME certificate reads are unavailable")
	}
	b, err := getter.GetBounded(certTable, []byte(id),
		maxClassicSQLCertificateRecordBytes)
	if nosql.IsErrNotFound(err) {
		return nil, acme.NewError(acme.ErrorMalformedType, "certificate %s not found", id)
	} else if err != nil {
		return nil, errors.Wrapf(err, "error loading certificate %s", id)
	}
	return decodeDBCertificate(id, b)
}

func decodeDBCertificate(id string, b []byte) (*acme.Certificate, error) {
	dbC := new(dbCert)
	if canonicalOrderJSON(b, dbC, maxClassicSQLCertificateRecordBytes) != nil ||
		dbC.ID != id ||
		!validAccountOrderID(dbC.AccountID) ||
		!validAccountOrderID(dbC.OrderID) {
		return nil, errors.Errorf("invalid stored ACME certificate %s", id)
	}

	certs, err := parseBundle(append(dbC.Leaf, dbC.Intermediates...))
	if err != nil {
		return nil, errors.Wrapf(err, "error parsing certificate chain for ACME certificate with ID %s", id)
	}

	return &acme.Certificate{
		ID:            dbC.ID,
		AccountID:     dbC.AccountID,
		OrderID:       dbC.OrderID,
		Leaf:          certs[0],
		Intermediates: certs[1:],
	}, nil
}

// GetCertificateBySerial retrieves and unmarshals an ACME certificate type from the
// datastore based on a certificate serial number.
func (db *DB) GetCertificateBySerial(ctx context.Context, serial string) (*acme.Certificate, error) {
	if db == nil || db.db == nil || ctx == nil || ctx.Err() != nil ||
		len(serial) == 0 || len(serial) > 64 {
		return nil, errors.New("invalid ACME certificate serial read")
	}
	getter, ok := db.db.(boundedPointGetter)
	if !ok {
		return nil, errors.New("bounded ACME serial reads are unavailable")
	}
	b, err := getter.GetBounded(certBySerialTable, []byte(serial),
		classicOwnerRecordLimit)
	if nosql.IsErrNotFound(err) {
		return nil, acme.NewError(acme.ErrorMalformedType, "certificate with serial %s not found", serial)
	} else if err != nil {
		return nil, errors.Wrapf(err, "error loading certificate ID for serial %s", serial)
	}

	dbSerial := new(dbSerial)
	if canonicalOrderJSON(b, dbSerial, classicOwnerRecordLimit) != nil ||
		dbSerial.Serial != serial ||
		!validAccountOrderID(dbSerial.CertificateID) {
		return nil, errors.Errorf("invalid stored ACME serial %s", serial)
	}

	return db.GetCertificate(ctx, dbSerial.CertificateID)
}

func parseBundle(b []byte) ([]*x509.Certificate, error) {
	var (
		err    error
		block  *pem.Block
		bundle []*x509.Certificate
	)
	for len(b) > 0 {
		block, b = pem.Decode(b)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, errors.New("error decoding PEM: data contains block that is not a certificate")
		}
		var crt *x509.Certificate
		slh, slhErr := casapi.ParseSLHCertificate(block.Bytes,
			composite.DERLimits{
				MaxBytes: composite.MaxTransportChainDERBytes,
				MaxDepth: 32, MaxElements: 10000,
			})
		if slhErr == nil {
			var typed *composite.SLHCertificate
			typed, err = slh.SLH()
			if err == nil {
				crt, err = typed.Metadata()
			}
		} else {
			crt, err = x509.ParseCertificate(block.Bytes)
		}
		if err == nil && crt == nil {
			return nil, errors.New("error parsing x509 certificate: empty metadata")
		}
		if err != nil {
			return nil, errors.Wrapf(err, "error parsing x509 certificate")
		}
		bundle = append(bundle, crt)
	}
	if len(b) > 0 {
		return nil, errors.New("error decoding PEM: unexpected data")
	}
	return bundle, nil
}
