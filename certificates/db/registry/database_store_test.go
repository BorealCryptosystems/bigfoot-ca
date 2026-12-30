// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/testutil"
)

func TestDatabaseRegistrySQL(t *testing.T) {
	for _, target := range testutil.SQLBackends(t) {
		t.Run(target.Name, func(t *testing.T) {
			opened, err := nosql.New(target.Name, target.DSN)
			must(t, err)
			db := opened.(database.TransactionalDB)
			f := fixture{key: newKey(t)}
			f.c.Site = Site{Authority: uuid.New(), Attempt: uuid.New(), Domain: uuid.New(), Engine: Engine(target.Name), Role: role, Schema: schema, KeyPlan: digest("approved key"), Configuration: digest("approved config")}
			f.csr, err = x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "registry"}}, f.key)
			must(t, err)
			t.Cleanup(func() { must(t, opened.DeleteTable(databaseTable(f.c.Site))); must(t, opened.Close()) })
			if _, err := InitializeDatabase(t.Context(), db, f.c.Site, f.csr, f.prove); err == nil {
				t.Fatal("missing schema accepted")
			}
			must(t, PrepareDatabaseSchema(db, f.c.Site))
			f.c, err = InitializeDatabase(t.Context(), db, f.c.Site, f.csr, f.prove)
			must(t, err)
			if _, err := InitializeDatabase(t.Context(), db, f.c.Site, f.csr, f.prove); err == nil {
				t.Fatal("registry reset")
			}
			peers := make([]*Store, 0, 2)
			for range 2 {
				peer, err := nosql.New(target.Name, target.DSN, nosql.WithSQLSchemaValidationOnly())
				must(t, err)
				store, err := OpenDatabase(peer.(database.TransactionalDB), f.c)
				if err != nil {
					peer.Close()
					t.Fatal(err)
				}
				peers = append(peers, store)
				t.Cleanup(func() { must(t, store.Close()) })
				csr, err := store.InitialCSR()
				must(t, err)
				if !bytes.Equal(csr, f.csr) {
					t.Fatal("CSR changed")
				}
				if _, err := NewGuard([]*Store{store}, time.Second, 4); err == nil {
					t.Fatal("local effect guard admitted shared storage")
				}
			}
			databaseRegistryCycle(t, peers[0], peers[1], f)
			key := f.c.index("test-record")
			must(t, peers[0].run(true, func(tx transaction) error { return tx.set(key, []byte("shared")) }))
			must(t, peers[1].run(false, func(tx transaction) error {
				v, err := tx.get(key)
				if !bytes.Equal(v, []byte("shared")) {
					t.Fatal("separate registry")
				}
				return err
			}))
			changed := f.c
			changed.PublicKey = digest("different")
			candidate, err := nosql.New(target.Name, target.DSN, nosql.WithSQLSchemaValidationOnly())
			must(t, err)
			defer candidate.Close()
			if s, err := OpenDatabase(candidate.(database.TransactionalDB), changed); err == nil {
				s.Close()
				t.Fatal("identity mismatch accepted")
			}
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			if _, err := InitializeDatabase(ctx, db, f.c.Site, f.csr, f.prove); err == nil {
				t.Fatal("cancelled initialization")
			}
		})
	}
}

// Exercise the registry data contract, not a SQL service effect guard.
func databaseRegistryCycle(t *testing.T, writer, reader *Store, f fixture) {
	t.Helper()
	writer.now = clock
	reader.now = clock
	e := primary(t, writer, f)
	request, tbs := plan(t, e, 7001, "database-cycle")
	id, err := writer.Reserve(request)
	must(t, err)
	if _, err := reader.Receipt(id); err != ErrMissing {
		t.Fatal("uncommitted receipt", err)
	}
	changed := request
	changed.RequestHash = digest("changed request")
	if _, err := reader.Reserve(changed); err != ErrConflict {
		t.Fatal("duplicate reservation", err)
	}
	certificate := sign(t, e, tbs)
	invalid := bytes.Clone(certificate)
	invalid[len(invalid)-1] ^= 1
	if err := writer.Complete(id, invalid, clock()); err == nil {
		t.Fatal("invalid certificate persisted")
	}
	must(t, writer.Complete(id, certificate, clock()))
	if err := reader.Complete(id, certificate, clock()); err != ErrConflict {
		t.Fatal("duplicate publication", err)
	}
	receipt, err := reader.Receipt(id)
	must(t, err)
	if !bytes.Equal(receipt.Leaf, certificate) {
		t.Fatal("receipt mismatch")
	}
	receipt.Leaf[0] ^= 1
	reread, err := reader.Receipt(id)
	must(t, err)
	if !bytes.Equal(reread.Leaf, certificate) {
		t.Fatal("caller changed store bytes")
	}
	entries, next, err := reader.Entries(ByAccount(request.Account), 0, 10)
	must(t, err)
	if len(entries) != 1 || entries[0] != id || next != 1 {
		t.Fatal("missing reverse index")
	}
}
