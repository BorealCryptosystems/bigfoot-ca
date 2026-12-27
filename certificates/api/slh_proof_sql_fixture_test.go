// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"net/url"
	"os"
	"strings"
	"testing"

	adminnosql "github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/smallstep/nosql"
)

func prepareSLHProofSQLHTTP(t *testing.T, driver, dataSource string) {
	t.Helper()
	if os.Getenv("BIGFOOT_DISPOSABLE_PROOF_SQL") != "1" {
		t.Fatal("SLH HTTP fixture requires an explicitly disposable database")
	}
	store, err := nosql.New(driver, dataSource)
	if err != nil {
		t.Fatal("cannot open isolated SLH HTTP fixture")
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Error("cannot close SLH HTTP preparation handle")
		}
	}()
	for _, table := range append(db.AuthorityTableNames(), adminnosql.TableNames()...) {
		if err := store.CreateTable(table); err != nil {
			t.Fatal("cannot prepare SLH HTTP fixture tables")
		}
	}
	if err := (&db.DB{DB: store}).EnsureSharedSLHProofCapacity(true); err != nil {
		t.Fatal("cannot prepare SLH HTTP fixture value capacity")
	}
}

func failSLHSharedFixture(t *testing.T, phase, dataSource string, err error) {
	t.Helper()
	message := strings.ReplaceAll(err.Error(), dataSource, "[connection]")
	if parsed, parseErr := url.Parse(dataSource); parseErr == nil && parsed.User != nil {
		if password, found := parsed.User.Password(); found && password != "" {
			message = strings.ReplaceAll(message, password, "[credential]")
			message = strings.ReplaceAll(message, url.QueryEscape(password), "[credential]")
		}
	}
	// The shared fixture also accepts the driver's user:password@network DSN.
	if at := strings.LastIndex(dataSource, "@"); at >= 0 {
		if colon := strings.IndexByte(dataSource[:at], ':'); colon >= 0 {
			if password := dataSource[colon+1 : at]; password != "" {
				message = strings.ReplaceAll(message, password, "[credential]")
			}
		}
	}
	t.Fatalf("%s: %s", phase, message)
}
