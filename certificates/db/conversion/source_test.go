// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package conversion

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"testing"
	"time"

	"github.com/smallstep/nosql"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
)

func legacyPublicMaterial(t *testing.T) (issuerPEM, der []byte, rev *db.RevokedCertificateInfo, list *db.CertificateRevocationListInfo) {
	t.Helper()
	at := time.Date(2026, time.December, 1, 12, 0, 0, 0, time.UTC)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	sourceMust(t, err)
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(11),
		Subject:      pkix.Name{CommonName: "Conversion CA"},
		NotBefore:    at.Add(-time.Hour), NotAfter: at.Add(4 * time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	wire, err := x509.CreateCertificate(rand.Reader, ca, ca, &key.PublicKey, key)
	sourceMust(t, err)
	ca, err = x509.ParseCertificate(wire)
	sourceMust(t, err)
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(55),
		Subject:      pkix.Name{CommonName: "leaf.example.test"},
		NotBefore:    at.Add(-time.Minute), NotAfter: at.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	holder, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	sourceMust(t, err)
	der, err = x509.CreateCertificate(rand.Reader, leaf, ca, &holder.PublicKey, key)
	sourceMust(t, err)
	rev = &db.RevokedCertificateInfo{
		Serial: "55", ReasonCode: 3, ProvisionerID: "p1", RevokedAt: at, ExpiresAt: leaf.NotAfter,
	}
	template := &x509.RevocationList{
		Number: big.NewInt(3), ThisUpdate: at, NextUpdate: at.Add(time.Hour),
		RevokedCertificateEntries: []x509.RevocationListEntry{
			{SerialNumber: leaf.SerialNumber, RevocationTime: at, ReasonCode: rev.ReasonCode},
		},
	}
	signed, err := x509.CreateRevocationList(rand.Reader, template, ca, key)
	sourceMust(t, err)
	list = &db.CertificateRevocationListInfo{Number: 3, ExpiresAt: template.NextUpdate, Duration: time.Hour, DER: signed}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: wire}), der, rev, list
}

func changeLegacySource(t *testing.T, src Source, change func(nosql.DB)) Source {
	t.Helper()
	driver, err := nosql.New(string(src.Engine), src.Path, nosql.WithBadgerFileLoadingMode(nosql.BadgerFileIO))
	sourceMust(t, err)
	func() {
		defer func() { sourceMust(t, driver.Close()) }()
		change(driver)
	}()
	src.Seal, err = SourceSeal(src.Path, src.Engine, src.Limits)
	sourceMust(t, err)
	return src
}

func TestFrozenSource(t *testing.T) {
	ca, der, rev, list := legacyPublicMaterial(t)
	for _, engine := range []registry.Engine{registry.Bolt, registry.BadgerV1, registry.BadgerV2} {
		t.Run(string(engine), func(t *testing.T) {
			src := sealedSource(t, engine, ca, der, rev, list)
			snap, err := readSource(src)
			if err != nil {
				if snap != nil {
					t.Fatal(err, snap.Unknown)
				}
				t.Fatal(err)
			}
			if !bytes.Equal(snap.Certificates["55"], der) || snap.Metadata["55"].Provisioner.ID != "p1" ||
				snap.Revocations["55"].ReasonCode != 3 || snap.CRL == nil || !bytes.Equal(snap.CRL.DER, list.DER) ||
				len(snap.Unknown) != 0 || snap.Inventory == (registry.Digest{}) || !src.unchanged() {
				t.Fatal("historical inventory differs")
			}
			second, err := readSource(src)
			sourceMust(t, err)
			if second.Inventory != snap.Inventory {
				t.Fatal("unstable inventory")
			}
			driver, err := nosql.New(string(engine), src.Path, nosql.WithBadgerFileLoadingMode(nosql.BadgerFileIO))
			sourceMust(t, err)
			_, err = SourceSeal(src.Path, engine, src.Limits)
			sourceMust(t, driver.Close())
			if err == nil {
				t.Fatal("writer was not excluded")
			}
			src = changeLegacySource(t, src, func(driver nosql.DB) {
				sourceMust(t, driver.CreateTable([]byte("unknown")))
			})
			bad, err := readSource(src)
			if err == nil || bad == nil || len(bad.Unknown) == 0 || !src.unchanged() {
				t.Fatal("unknown table not reported")
			}
		})
	}
}

func TestFrozenSourceLimits(t *testing.T) {
	ca, der, rev, list := legacyPublicMaterial(t)
	src := sealedSource(t, registry.Bolt, ca, der, rev, list)
	other, _, _, _ := legacyPublicMaterial(t)
	for name, change := range map[string]func(*Source){
		"foreign PEM": func(s *Source) { s.IssuerPEM = other },
		"format":      func(s *Source) { s.Format = "0.3.1" },
		"freeze":      func(s *Source) { s.Freeze = registry.Digest{} },
		"seal":        func(s *Source) { s.Seal = sha256.Sum256(der) },
		"rows":        func(s *Source) { s.Limits.MaxRows = 1 },
		"bytes":       func(s *Source) { s.Limits.MaxBytes = 1 },
		"engine":      func(s *Source) { s.Engine = registry.BadgerV2 },
		"no path":     func(s *Source) { s.Path = "" },
		"absent":      func(s *Source) { s.Path += ".missing" },
	} {
		t.Run(name, func(t *testing.T) {
			copy := src
			change(&copy)
			if _, err := readSource(copy); err == nil || !src.unchanged() {
				t.Fatal("unsafe conversion or changed source")
			}
			if name == "absent" {
				if _, err := os.Stat(copy.Path); !os.IsNotExist(err) {
					t.Fatal("inspection created a database")
				}
			}
		})
	}
}

func TestLegacySourceInconsistencies(t *testing.T) {
	ca, der, rev, list := legacyPublicMaterial(t)
	corruptRev := *rev
	corruptRev.ReasonCode = 4
	data, err := json.Marshal(corruptRev)
	sourceMust(t, err)
	for _, tc := range []struct {
		name  string
		table string
		key   string
		value []byte
	}{
		{"old local role", legacyRoles, "authority", []byte(`{"version":3,"role":"classic"}`)},
		{"order marker", "acme_order_schema_v3", "complete", []byte("v2")},
		{"wrong serial", "x509_certs", "56", der},
		{"orphan attribution", "x509_certs_data", "57", []byte("{}")},
		{"orphan revocation", "revoked_x509_certs", "58", data},
		{"published decision", "revoked_x509_certs", "55", data},
		{"malformed retirement", "x509_certs_data", "retired-issuer-v1:unknown", der},
		{"dangling intent", legacyRoles, "ra1:prepared", data},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := sealedSource(t, registry.Bolt, ca, der, rev, list)
			src = changeLegacySource(t, src, func(driver nosql.DB) {
				sourceMust(t, driver.Set([]byte(tc.table), []byte(tc.key), tc.value))
			})
			result, err := readSource(src)
			if err == nil || result == nil || len(result.Unknown) == 0 || !src.unchanged() {
				t.Fatal("inconsistent source admitted or changed")
			}
		})
	}
}
