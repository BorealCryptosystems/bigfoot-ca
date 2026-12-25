// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package conversion

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"path/filepath"
	"testing"

	"github.com/smallstep/nosql"

	acmedb "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
)

func sourceMust(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// Create the private test parent through the production ACL-aware creator.
// The frozen authority and disposable working directory are siblings.
func sourcePrivate(t *testing.T) string {
	t.Helper()
	parent := filepath.Join(t.TempDir(), "private")
	_, err := registry.Begin(parent, registry.Bolt, sha256.Sum256([]byte("fixture key plan")), sha256.Sum256([]byte("fixture config")))
	sourceMust(t, err)
	return parent
}

func sealedSource(t *testing.T, engine registry.Engine, issuerPEM, leafDER []byte, revoked *db.RevokedCertificateInfo, crl *db.CertificateRevocationListInfo) Source {
	t.Helper()
	parent := sourcePrivate(t)
	src := Source{
		Path: filepath.Join(parent, "legacy"), WorkDir: parent, Engine: engine, Format: "0.4.0",
		Limits:    SourceLimits{MaxFiles: 64, MaxRows: 1024, MaxBytes: 64 << 20},
		Freeze:    sha256.Sum256([]byte("offline freeze evidence")),
		IssuerPEM: issuerPEM,
	}
	raw, _ := pem.Decode(issuerPEM)
	if raw == nil {
		t.Fatal("issuer PEM required")
	}
	hash := sha256.Sum256(raw.Bytes)
	role, err := json.Marshal(legacyRole{LocalSchema: "bigfoot-local-1", LocalIssuerHash: hash[:], Version: 3, Role: "classic"})
	sourceMust(t, err)
	driver, err := nosql.New(string(engine), src.Path, nosql.WithBadgerFileLoadingMode(nosql.BadgerFileIO))
	sourceMust(t, err)
	defer func() {
		if driver != nil {
			sourceMust(t, driver.Close())
		}
	}()
	for _, name := range legacyTables() {
		sourceMust(t, driver.CreateTable(name))
	}
	tx, _, err := acmedb.BuildEmptyOrdersV3Tx(acmedb.OrderV3Limits{}, []byte(legacyRoles), []byte("authority"), role)
	sourceMust(t, err)
	sourceMust(t, driver.Update(tx))
	store := &db.DB{DB: driver}
	if leafDER != nil {
		leaf, err := x509.ParseCertificate(leafDER)
		sourceMust(t, err)
		sourceMust(t, store.StoreCertificate(leaf))
		data, err := json.Marshal(db.CertificateData{Provisioner: &db.ProvisionerData{ID: "p1", Name: "issuer", Type: "JWK"}})
		sourceMust(t, err)
		sourceMust(t, driver.Set([]byte("x509_certs_data"), []byte(leaf.SerialNumber.String()), data))
	}
	if revoked != nil {
		sourceMust(t, store.Revoke(revoked))
	}
	if crl != nil {
		sourceMust(t, store.StoreCRL(crl))
	}
	err = driver.Close()
	driver = nil
	sourceMust(t, err)
	src.Seal, err = SourceSeal(src.Path, engine, src.Limits)
	sourceMust(t, err)
	return src
}
