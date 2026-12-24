// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/maintenancetest"
	"github.com/smallstep/nosql"
)

func TestRecoveryDigest(t *testing.T) {
	dir := t.TempDir()
	maintenancetest.PrivateDirectory(t, dir)
	path := filepath.Join(dir, "ca.json")
	location := filepath.Join(dir, "cold.db")
	db, err := nosql.New("bbolt", location)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	source, err := json.Marshal(location)
	if err != nil {
		t.Fatal(err)
	}
	update := func(fields string) {
		t.Helper()
		data := fmt.Sprintf(`{"db":{"type":"bbolt","dataSource":%s},%s}`, source, fields)
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		maintenancetest.PrivateFile(t, path)
	}
	var out bytes.Buffer
	for _, bad := range []string{`"restoration":null`, `"restoration":""`, `"Restoration":"suspended"`, `"restoration":"sha256:00"`, `"restoration":"suspended","restoration":"suspended"`} {
		update(bad)
		if _, err := config.LoadConfiguration(path); err == nil {
			t.Fatal("ambiguous or invalid guard accepted")
		}
		if err := recoveryDigest([]string{path}, &out); err == nil || out.Len() != 0 {
			t.Fatal("unexpected digest")
		}
	}
	update(`"restoration":"suspended"`)
	if err := recoveryDigest([]string{path}, &out); err != nil {
		t.Fatal(err)
	}
	pin := strings.TrimSpace(out.String())
	if len(pin) != 71 || !strings.HasPrefix(pin, "sha256:") {
		t.Fatal("invalid digest format")
	}
	update(fmt.Sprintf(`"restoration":%q`, pin))
	c, err := config.LoadConfiguration(path)
	if err != nil || c.CheckRecoverySuspension() == nil || inspectConfiguration(path).Valid {
		t.Fatal("pin did not require cold startup")
	}
	out.Reset()
	if err := recoveryDigest([]string{path}, &out); err == nil || out.Len() != 0 {
		t.Fatal("checkpoint accepted as a new suspended baseline")
	}
}
