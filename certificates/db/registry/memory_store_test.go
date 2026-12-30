//go:build nosqlmemory

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

func TestMemoryRegistryOwnership(t *testing.T) {
	opened, err := nosql.New("memory", "")
	must(t, err)
	db := opened.(database.TransactionalDB)
	f := fixture{key: newKey(t)}
	f.c.Site = Site{Authority: uuid.New(), Attempt: uuid.New(), Domain: uuid.New(), Engine: Memory, Role: role, Schema: schema, KeyPlan: digest("key"), Configuration: digest("configuration")}
	f.csr, err = x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "memory"}}, f.key)
	must(t, err)
	must(t, PrepareDatabaseSchema(db, f.c.Site))
	f.c, err = InitializeDatabase(t.Context(), db, f.c.Site, f.csr, f.prove)
	must(t, err)
	store, err := OpenDatabase(db, f.c)
	must(t, err)
	if other, err := OpenDatabase(db, f.c); !errors.Is(err, ErrBusy) {
		if other != nil {
			other.Close()
		}
		t.Fatal("second owner", err)
	}
	csr, err := store.InitialCSR()
	must(t, err)
	if !bytes.Equal(csr, f.csr) {
		t.Fatal("wrong enrollment")
	}
	databaseRegistryCycle(t, store, store, f)
	must(t, store.Close())
	if _, err := store.InitialCSR(); !errors.Is(err, ErrClosed) {
		t.Fatal("closed registry", err)
	}
	if _, err := db.Get(databaseTable(f.c.Site), []byte("anything")); !errors.Is(err, database.ErrTransactionClosed) {
		t.Fatal("closed store", err)
	}
	if _, err := OpenDatabase(db, f.c); !errors.Is(err, ErrClosed) {
		t.Fatal("closed memory classified as busy", err)
	}
	fresh, err := nosql.New("memory", "")
	must(t, err)
	defer fresh.Close()
	if _, err := OpenDatabase(fresh.(database.TransactionalDB), f.c); err == nil {
		t.Fatal("destroyed memory recovered")
	}
}
