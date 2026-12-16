// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"errors"
	"os"
	"sync"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	storage "github.com/smallstep/nosql"
)

func TestBigfootSQLNonceIsConsumedOnceUnderConcurrency(t *testing.T) {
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
			const handles = 8
			const rounds = 8
			clients := make([]*DB, handles)
			for i := range clients {
				store, err := storage.New(backend.name, dsn)
				if err != nil {
					t.Fatalf("open SQL store: %v", err)
				}
				t.Cleanup(func() {
					if err := store.Close(); err != nil {
						t.Errorf("close SQL store: %v", err)
					}
				})
				clients[i], err = New(store)
				if err != nil {
					t.Fatalf("open ACME SQL adapter: %v", err)
				}
			}
			for round := range rounds {
				nonce, err := clients[0].CreateNonce(context.Background())
				if err != nil {
					t.Fatalf("create nonce: %v", err)
				}
				start := make(chan struct{})
				results := make(chan error, handles)
				var group sync.WaitGroup
				for _, client := range clients {
					group.Add(1)
					go func(client *DB) {
						defer group.Done()
						<-start
						results <- client.DeleteNonce(context.Background(), nonce)
					}(client)
				}
				close(start)
				group.Wait()
				close(results)
				successes := 0
				for err := range results {
					if err == nil {
						successes++
						continue
					}
					var problem *acme.Error
					if !errors.As(err, &problem) || problem.Type != acme.NewError(acme.ErrorBadNonceType, "").Type {
						t.Fatalf("unexpected nonce refusal: %v", err)
					}
				}
				if successes != 1 {
					t.Fatalf("round %d: accepted the nonce %d times, want one", round, successes)
				}
			}
			unique := make([]acme.Nonce, handles)
			for i, client := range clients {
				var err error
				unique[i], err = client.CreateNonce(context.Background())
				if err != nil {
					t.Fatalf("create distinct nonce %d: %v", i, err)
				}
			}
			start := make(chan struct{})
			results := make(chan error, handles)
			var group sync.WaitGroup
			for i, client := range clients {
				group.Add(1)
				go func(client *DB, nonce acme.Nonce) {
					defer group.Done()
					<-start
					results <- client.DeleteNonce(context.Background(), nonce)
				}(client, unique[i])
			}
			close(start)
			group.Wait()
			close(results)
			distinctSuccesses := 0
			for err := range results {
				if err == nil {
					distinctSuccesses++
					continue
				}
				t.Fatalf("distinct concurrent nonce refused: %v", err)
			}
			if distinctSuccesses != handles {
				t.Fatalf("consumed %d distinct nonces, want %d", distinctSuccesses, handles)
			}
		})
	}
	if !configured {
		t.Skip("no isolated SQL integration database configured")
	}
}
