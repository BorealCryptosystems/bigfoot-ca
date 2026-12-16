// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"

	mysqldriver "github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5"
)

// TestBigfootSQLCACertificateRestore runs in two phases around a real SQL
// backup/restore. It exercises the authority DB's certificate and metadata
// tables, not merely a generic nosql row.
func TestBigfootSQLCACertificateRestore(t *testing.T) {
	phase := os.Getenv("BIGFOOT_SQL_TEST_CA_RESTORE_PHASE")
	if phase == "" {
		t.Skip("SQL CA backup/restore phase not configured")
	}
	if phase != "seed" && phase != "verify" {
		t.Fatal("unknown SQL CA backup/restore phase")
	}
	const serial = "202612140042"
	var certificate *x509.Certificate
	if phase == "seed" {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		template := &x509.Certificate{
			SerialNumber: big.NewInt(202612140042),
			Subject: pkix.Name{
				CommonName: "Bigfoot SQL restore test",
			},
			NotBefore: time.Now().Add(-time.Minute),
			NotAfter:  time.Now().Add(time.Hour),
			KeyUsage:  x509.KeyUsageDigitalSignature,
		}
		der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		certificate, err = x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		fingerprint := sha256.Sum256(der)
		t.Logf("CERT_SHA256=%s", strings.ToUpper(hex.EncodeToString(fingerprint[:])))
	}
	expectedHash := os.Getenv("BIGFOOT_SQL_TEST_CA_RESTORE_HASH")
	if phase == "verify" && len(expectedHash) != 64 {
		t.Fatal("expected certificate SHA-256 is missing")
	}
	expectedDatabase := os.Getenv("BIGFOOT_SQL_TEST_CA_RESTORE_DB")
	if phase == "verify" && expectedDatabase == "" {
		t.Fatal("expected restored database name is missing")
	}
	for _, backend := range sqlCASBackends(t) {
		t.Run(backend.name, func(t *testing.T) {
			if phase == "verify" {
				var actualDatabase string
				if backend.name == "mysql" {
					parsed, err := mysqldriver.ParseDSN(backend.dsn)
					if err != nil {
						t.Fatal("invalid isolated MySQL DSN")
					}
					actualDatabase = parsed.DBName
				} else {
					parsed, err := pgx.ParseConfig(backend.dsn)
					if err != nil {
						t.Fatal("invalid isolated PostgreSQL DSN")
					}
					actualDatabase = parsed.Database
				}
				if actualDatabase != expectedDatabase {
					t.Fatal("verification DSN does not select the restored database")
				}
			}
			opened, err := New(&Config{
				Type:         backend.name,
				DataSource:   backend.dsn,
				MaxOpenConns: 2,
			})
			if err != nil {
				t.Fatal("opening SQL authority DB failed")
			}
			store, ok := opened.(*DB)
			if !ok {
				t.Fatal("SQL authority DB has unexpected type")
			}
			defer func() {
				if err := store.Shutdown(); err != nil {
					t.Error(err)
				}
			}()
			if phase == "seed" {
				if err := store.StoreCertificateChain(nil, certificate); err != nil {
					t.Fatal("storing certificate and metadata failed")
				}
			}
			got, err := store.GetCertificate(serial)
			if err != nil {
				t.Fatal("reading certificate failed")
			}
			if got.SerialNumber.String() != serial {
				t.Fatal("certificate serial changed")
			}
			if _, err := store.GetCertificateData(serial); err != nil {
				t.Fatal("certificate metadata is missing")
			}
			if phase == "verify" {
				fingerprint := sha256.Sum256(got.Raw)
				if !strings.EqualFold(hex.EncodeToString(fingerprint[:]), expectedHash) {
					t.Fatal("certificate DER changed after SQL restore")
				}
			}
		})
	}
}
