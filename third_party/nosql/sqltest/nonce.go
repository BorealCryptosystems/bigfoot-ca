// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package sqltest

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"
)

var testNonce = regexp.MustCompile("^[A-Za-z0-9_-]+=*$")

// NonceFaults controls a single disposable trigger. All identifiers are
// generated here. Callers supply only the target nonce.
type NonceFaults struct {
	Calls       func() int64
	AbortAlways func(string)
	Remove      func()
}

func AbortNonceOnce(t *testing.T, adminDSN, nonce string) NonceFaults {
	t.Helper()
	if !testNonce.MatchString(nonce) {
		t.Fatal("invalid test nonce")
	}
	direct := openFixture(t, "postgresql", adminDSN)
	suffix := time.Now().UnixNano()
	sequence := fmt.Sprintf("bigfoot_acme_nonce_seq_%d", suffix)
	function := fmt.Sprintf("bigfoot_acme_nonce_func_%d", suffix)
	trigger := fmt.Sprintf("bigfoot_acme_nonce_trigger_%d", suffix)
	for _, statement := range []string{
		fmt.Sprintf("CREATE SEQUENCE %q START WITH 1", sequence),
		fmt.Sprintf(`CREATE FUNCTION %q() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
BEGIN
    IF OLD.nkey = '%s' AND nextval('%s') = 1 THEN
        RAISE EXCEPTION 'test serialization abort' USING ERRCODE = '40001';
    END IF;
    RETURN OLD;
END;
$$`, function, strings.ReplaceAll(string(nonce), "'", "''"), sequence),
		fmt.Sprintf("CREATE TRIGGER %q BEFORE DELETE ON nonces FOR EACH ROW EXECUTE FUNCTION %q()", trigger, function),
	} {
		if _, err := direct.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		for _, statement := range []string{
			fmt.Sprintf("DROP TRIGGER IF EXISTS %q ON nonces", trigger),
			fmt.Sprintf("DROP FUNCTION IF EXISTS %q()", function),
			fmt.Sprintf("DROP SEQUENCE IF EXISTS %q", sequence),
		} {
			if _, err := direct.Exec(statement); err != nil {
				t.Error(err)
			}
		}
	})

	return NonceFaults{
		Calls: func() int64 {
			var triggerCalls int64
			if err := direct.QueryRow(fmt.Sprintf("SELECT last_value FROM %q", sequence)).Scan(&triggerCalls); err != nil {
				t.Fatal(err)
			}

			return triggerCalls
		},
		AbortAlways: func(failureNonce string) {
			if !testNonce.MatchString(failureNonce) {
				t.Fatal("invalid test nonce")
			}
			if _, err := direct.Exec(fmt.Sprintf(`CREATE OR REPLACE FUNCTION %q() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
BEGIN
    IF OLD.nkey = '%s' THEN
        PERFORM nextval('%s');
        RAISE EXCEPTION 'test persistent serialization abort' USING ERRCODE = '40001';
    END IF;
    RETURN OLD;
END;
$$`, function, strings.ReplaceAll(string(failureNonce), "'", "''"), sequence)); err != nil {
				t.Fatal(err)
			}

		},
		Remove: func() {
			if _, err := direct.Exec(fmt.Sprintf("DROP TRIGGER %q ON nonces", trigger)); err != nil {
				t.Fatal(err)
			}

		},
	}
}
