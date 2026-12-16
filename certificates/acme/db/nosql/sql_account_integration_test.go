// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"sync"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	mysqldriver "github.com/go-sql-driver/mysql"
	storage "github.com/smallstep/nosql"
)

// This test uses two independent database handles on a real, isolated SQL
// server. It exercises concurrent ACME adapter startup and account creation.
func TestBigfootSQLAccountKeyUniqueAcrossInstances(t *testing.T) {
	configureSQLTestMySQLTLS(t)
	configured := false
	for _, backend := range []struct {
		name string
		env  string
	}{
		{name: "postgresql", env: "BIGFOOT_SQL_TEST_POSTGRES_DSN"},
		{name: "mysql", env: "BIGFOOT_SQL_TEST_MYSQL_DSN"},
	} {
		dsn := os.Getenv(backend.env)
		if dsn == "" {
			continue
		}
		configured = true
		t.Run(backend.name, func(t *testing.T) {
			type opened struct {
				store storage.DB
				acme  *DB
				err   error
				ready bool
			}
			var clients [2]opened
			var group sync.WaitGroup
			for index := range clients {
				group.Add(1)
				go func(index int) {
					defer group.Done()
					clients[index].store, clients[index].err = storage.New(backend.name, dsn)
					if clients[index].err == nil {
						clients[index].ready = true
						clients[index].acme, clients[index].err = New(clients[index].store)
					}
				}(index)
			}
			group.Wait()
			t.Cleanup(func() {
				for _, client := range clients {
					if client.ready {
						if err := client.store.Close(); err != nil {
							t.Errorf("closing isolated SQL store: %T", err)
						}
					}
				}
			})
			for _, client := range clients {
				if client.err != nil || client.acme == nil {
					t.Fatalf("concurrent SQL ACME adapter startup failed: %T", client.err)
				}
			}
			const contenders = 8
			const rounds = 8
			for round := range rounds {
				key := rolloverInteractionKey(t)
				kid := rolloverInteractionID(t, key)
				var accounts [contenders]*acme.Account
				var errs [contenders]error
				start := make(chan struct{})
				for index := range accounts {
					accounts[index] = &acme.Account{
						Key:             key,
						Status:          acme.StatusValid,
						ProvisionerName: "acme",
					}
					group.Add(1)
					go func(index int) {
						defer group.Done()
						<-start
						errs[index] = clients[index%len(clients)].acme.CreateAccount(context.Background(), accounts[index])
					}(index)
				}
				close(start)
				group.Wait()
				successes := 0
				winningID := ""
				for index, err := range errs {
					if err == nil {
						successes++
						winningID = accounts[index].ID
					}
				}
				if successes != 1 {
					t.Fatalf("round %d: concurrent account creation successes=%d, want one", round, successes)
				}
				indexed, err := clients[1].acme.GetAccountByKeyID(context.Background(), kid)
				if err != nil || indexed == nil || indexed.ID != winningID {
					t.Fatalf("round %d: SQL account key index does not identify the winner: %T", round, err)
				}
				for index, account := range accounts {
					if errs[index] != nil {
						if _, err := clients[0].acme.GetAccount(context.Background(), account.ID); err == nil {
							t.Fatalf("round %d: losing account was persisted", round)
						}
					}
				}
			}
		})
	}
	if !configured {
		t.Skip("no isolated SQL integration database configured")
	}
}

var sqlTestTLSOnce sync.Once
var sqlTestTLSErr error

func configureSQLTestMySQLTLS(t *testing.T) {
	t.Helper()
	if caFile := os.Getenv("BIGFOOT_SQL_TEST_MYSQL_TLS_CA_FILE"); caFile != "" {
		sqlTestTLSOnce.Do(func() {
			caPEM, err := os.ReadFile(caFile)
			if err != nil {
				sqlTestTLSErr = err
				return
			}
			roots := x509.NewCertPool()
			if !roots.AppendCertsFromPEM(caPEM) {
				sqlTestTLSErr = fmt.Errorf("isolated MySQL test CA contains no certificate")
				return
			}
			sqlTestTLSErr = mysqldriver.RegisterTLSConfig("bigfoot-v01-verified", &tls.Config{
				RootCAs:    roots,
				ServerName: "localhost",
				MinVersion: tls.VersionTLS12,
			})
		})
		if sqlTestTLSErr != nil {
			t.Fatalf("registering isolated MySQL TLS configuration failed: %v", sqlTestTLSErr)
		}
	}
}
