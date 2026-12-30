// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/testutil"
)

func TestDatabaseInitialization(t *testing.T) {
	for _, target := range testutil.SQLBackends(t) {
		t.Run(target.Name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "intent")
			site, err := Begin(dir, Engine(target.Name), digest("key-plan"), digest("configuration"))
			must(t, err)
			f := fixture{key: newKey(t), c: Config{Site: site}}
			f.csr, err = x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
				Subject: pkix.Name{CommonName: "database-initialization"},
			}, f.key)
			must(t, err)
			opened, err := nosql.New(target.Name, target.DSN)
			must(t, err)
			db := opened.(database.TransactionalDB)
			t.Cleanup(func() {
				must(t, db.DeleteTable(databaseTable(site)))
				must(t, db.Close())
			})
			must(t, PrepareDatabaseSchema(db, site))
			proofs := 0
			verify := func(site Site, spki, challenge []byte) error {
				proofs++
				return f.prove(site, spki, challenge)
			}
			// A rejected proof must not publish a binding before SQL commit.
			_, rejected := ResumeDatabase(t.Context(), dir, db, site, f.csr,
				func(Site, []byte, []byte) error { return ErrInvalid })
			if !errors.Is(rejected, ErrInvalid) {
				t.Fatal("proof rejection lost", rejected)
			}
			if _, err := os.Lstat(filepath.Join(dir, bindingFile)); !os.IsNotExist(err) {
				t.Fatal("binding published before commit")
			}
			cancelled, cancel := context.WithCancel(t.Context())
			_, interrupted := ResumeDatabase(cancelled, dir, db, site, f.csr,
				func(site Site, spki, challenge []byte) error {
					err := f.prove(site, spki, challenge)
					cancel()
					return err
				})
			if !errors.Is(interrupted, context.Canceled) || errors.Is(interrupted, ErrUncertain) {
				t.Fatal("pre-transaction cancellation misclassified", interrupted)
			}
			cfg, err := ResumeDatabase(t.Context(), dir, db, site, f.csr, verify)
			must(t, err)
			if proofs != 1 {
				t.Fatal("initial possession proof missing")
			}
			// Reconcile a missing publication with the exact committed CSR, not
			// another call to the signer. SQL remains the only registry store.
			must(t, os.Remove(filepath.Join(dir, configFile)))
			must(t, os.Remove(filepath.Join(dir, sealedFile)))
			again, err := ResumeDatabase(t.Context(), dir, db, site, f.csr, verify)
			must(t, err)
			if again != cfg || proofs != 1 {
				t.Fatal("reconciliation changed identity or repeated proof")
			}
			if _, err := Resume(dir, site, f.csr, verify); err == nil {
				t.Fatal("local initialization accepted a shared engine")
			}
			if _, err := os.Lstat(filepath.Join(dir, dataDir)); !os.IsNotExist(err) {
				t.Fatal("local store exists")
			}
			changed, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
				Subject: pkix.Name{CommonName: "changed"},
			}, f.key)
			must(t, err)
			if _, err := ResumeDatabase(t.Context(), dir, db, site, changed, verify); err == nil {
				t.Fatal("CSR substitution accepted")
			}
			// A completed local marker cannot authorize reinitialization after
			// loss of the SQL binding, even when the exact CSR is still supplied.
			must(t, db.Modify(t.Context(), registryLimits, func(tx database.WriteTransaction) error {
				return tx.Del(databaseTable(site), encode([]byte("site")))
			}))
			if _, err := ResumeDatabase(t.Context(), dir, db, site, f.csr, verify); err == nil {
				t.Fatal("lost database binding was recreated")
			}
			if proofs != 1 {
				t.Fatal("failed recovery called signer")
			}
		})
	}
}
