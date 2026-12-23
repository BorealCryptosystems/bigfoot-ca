// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package rajson checks the exact field names of security-sensitive RA objects.
package rajson

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strings"
	"unicode/utf8"
)

var errInvalid = errors.New("invalid RA object")

// Decode rejects null, duplicate names, unknown fields, excess nesting and trailing data.
// Only structs and slices of concrete values are part of the wire schema.
func Decode(data []byte, value any) error {
	if !utf8.Valid(data) {
		return errInvalid
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	if err := check(d, reflect.TypeOf(value).Elem(), 0); err != nil {
		return errInvalid
	}
	if _, err := d.Token(); err != io.EOF {
		return errInvalid
	}
	if err := json.Unmarshal(data, value); err != nil {
		return errInvalid
	}
	return nil
}

func check(d *json.Decoder, t reflect.Type, depth int) error {
	if depth > 8 {
		return errInvalid
	}
	tok, err := d.Token()
	if err != nil || tok == nil {
		return errInvalid
	}
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch t.Kind() {
	case reflect.Struct:
		if tok != json.Delim('{') {
			return errInvalid
		}
		names := map[string]reflect.Type{}
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			names[name] = f.Type
		}
		for d.More() {
			k, err := d.Token()
			key, ok := k.(string)
			field := names[key]
			if err != nil || !ok || field == nil {
				return errInvalid
			}
			delete(names, key)
			if err := check(d, field, depth+1); err != nil {
				return err
			}
		}
	case reflect.Slice:
		if tok != json.Delim('[') {
			return errInvalid
		}
		for d.More() {
			if err := check(d, t.Elem(), depth+1); err != nil {
				return err
			}
		}
	default:
		if _, ok := tok.(json.Delim); ok {
			return errInvalid
		}
		return nil
	}
	_, err = d.Token()
	return err
}
