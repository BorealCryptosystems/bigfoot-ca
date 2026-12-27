//go:build !nomysql

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package testutil

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"os"
	"sync"
	"testing"

	"github.com/go-sql-driver/mysql"
)

var mysqlTLSRegistration struct {
	once sync.Once
	err  error
}

func configureMySQLTLS(t testing.TB) {
	t.Helper()
	if caFile := os.Getenv("BIGFOOT_SQL_TEST_MYSQL_TLS_CA_FILE"); caFile != "" {
		mysqlTLSRegistration.once.Do(func() {
			configuration, err := mysqlTestTLSConfig(caFile)
			if err != nil {
				mysqlTLSRegistration.err = err
				return
			}
			mysqlTLSRegistration.err = mysql.RegisterTLSConfig("bigfoot-v01-verified", configuration)
		})
		if mysqlTLSRegistration.err != nil {
			t.Fatal(mysqlTLSRegistration.err)
		}
	}
}

func mysqlTestTLSConfig(caFile string) (*tls.Config, error) {
	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("test MySQL CA file has no certificate")
	}
	return &tls.Config{
		RootCAs:    roots,
		ServerName: "localhost",
		MinVersion: tls.VersionTLS12,
	}, nil
}
