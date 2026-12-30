// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package sqlatomic

import (
	"bytes"
	"database/sql"
	"fmt"
	"strings"

	"github.com/smallstep/nosql/database"
)

func (t *Transaction) Scan(table []byte, o database.ScanOptions, visit func([]byte, []byte) (bool, error)) error {
	if err := t.check(); err != nil {
		return err
	}
	if visit == nil || o.Validate(t.limits.MaxKeyBytes) != nil {
		return t.failed(database.ErrInvalidTransaction)
	}
	if err := t.table(table); err != nil {
		return err
	}
	args := []any{t.limits.MaxKeyBytes + 1, t.limits.MaxValueBytes + 1}
	query := fmt.Sprintf("SELECT SUBSTRING(nkey,1,%s),SUBSTRING(nvalue,1,%s),OCTET_LENGTH(nvalue) FROM %s", t.parameter(1), t.parameter(2), t.dialect.Quote(string(table)))
	conditions := []string{}
	for _, b := range []struct {
		op    string
		value []byte
	}{{">=", o.First}, {"<", o.Last}} {
		if len(b.value) > 0 {
			args = append(args, bytes.Clone(b.value))
			conditions = append(conditions, "nkey"+b.op+t.parameter(len(args)))
		}
	}
	direction := "ASC"
	op := ">="
	if o.Order == database.ScanDescending {
		direction = "DESC"
		op = "<="
	}
	if len(o.Start) > 0 {
		args = append(args, bytes.Clone(o.Start))
		conditions = append(conditions, "nkey"+op+t.parameter(len(args)))
	}
	if len(conditions) > 0 {
		query += " WHERE " + strings.Join(conditions, " AND ")
	}
	args = append(args, o.Limit)
	query += " ORDER BY nkey " + direction + " LIMIT " + t.parameter(len(args))
	rows, err := t.native.QueryContext(t.ctx, query, args...)
	if err != nil {
		return t.failed(err)
	}
	defer rows.Close()
	for rows.Next() {
		if err := t.check(); err != nil {
			return err
		}
		var key, value []byte
		var size sql.NullInt64
		if err := rows.Scan(&key, &value, &size); err != nil {
			return t.failed(err)
		}
		if !size.Valid || len(key) == 0 {
			return t.failed(database.ErrInvalidTransaction)
		}
		if len(key) > t.limits.MaxKeyBytes || size.Int64 > int64(t.limits.MaxValueBytes) {
			return t.failed(database.ErrRecordTooLarge)
		}
		t.visiting = true
		more, e := visit(bytes.Clone(key), append([]byte{}, value...))
		t.visiting = false
		if e != nil {
			return t.failed(e)
		}
		if err := t.check(); err != nil {
			return err
		}
		if !more {
			break
		}
	}
	if err := rows.Err(); err != nil {
		return t.failed(err)
	}
	if err := rows.Close(); err != nil {
		return t.failed(err)
	}
	return t.check()
}
