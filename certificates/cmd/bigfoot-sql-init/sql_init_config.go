// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
)

const maxInitDBConfigBytes = 1 << 20

func readInitDBConfig(path string) (db.Config, error) {
	var empty db.Config
	if !filepath.IsAbs(path) {
		return empty, errors.New("initialization DB configuration path must be absolute")
	}
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() ||
		before.Size() > maxInitDBConfigBytes {
		return empty, errors.New("initialization DB configuration must be a bounded regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return empty, errors.New("cannot open initialization DB configuration")
	}
	info, statErr := f.Stat()
	if statErr != nil || !info.Mode().IsRegular() ||
		!os.SameFile(before, info) ||
		runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		return empty, errors.Join(errors.New("initialization DB configuration must be owner-only"), f.Close())
	}
	data, readErr := io.ReadAll(io.LimitReader(f, maxInitDBConfigBytes+1))
	closeErr := f.Close()
	if readErr != nil || closeErr != nil || len(data) > maxInitDBConfigBytes {
		return empty, errors.New("cannot read bounded initialization DB configuration")
	}
	return decodeInitDBConfig(data)
}

func decodeInitDBConfig(data []byte) (db.Config, error) {
	var result db.Config
	reader := json.NewDecoder(bytes.NewReader(data))
	first, err := reader.Token()
	if err != nil || first != json.Delim('{') {
		return result, errors.New("initialization DB configuration must be one JSON object")
	}
	allowed := map[string]struct{}{
		"type": {}, "dataSource": {}, "database": {},
		"maxOpenConns": {}, "sqlOperationTimeout": {},
	}
	seen := make(map[string]struct{}, len(allowed))
	for reader.More() {
		field, err := reader.Token()
		name, ok := field.(string)
		if err != nil || !ok {
			return result, errors.New("invalid initialization DB configuration field")
		}
		if _, ok := allowed[name]; !ok {
			return result, errors.New("unknown initialization DB configuration field")
		}
		folded := strings.ToLower(name)
		if _, exists := seen[folded]; exists {
			return result, errors.New("duplicate initialization DB configuration field")
		}
		seen[folded] = struct{}{}
		var raw json.RawMessage
		if err := reader.Decode(&raw); err != nil {
			return result, errors.New("invalid initialization DB configuration value")
		}
	}
	last, err := reader.Token()
	if err != nil || last != json.Delim('}') {
		return result, errors.New("invalid initialization DB configuration object")
	}
	if _, err := reader.Token(); err != io.EOF {
		return result, errors.New("extra JSON after initialization DB configuration")
	}
	strict := json.NewDecoder(bytes.NewReader(data))
	strict.DisallowUnknownFields()
	if err := strict.Decode(&result); err != nil || result.Type == "" ||
		result.DataSource == "" || result.Database == "" {
		return db.Config{}, errors.New("invalid initialization DB configuration")
	}
	return result, nil
}
