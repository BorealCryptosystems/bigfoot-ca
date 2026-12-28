//go:build !nopgx

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package testutil

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/smallstep/nosql/database"
)

type postgresDeleteConflict struct {
	db       *sql.DB
	table    string
	sequence string
	function string
	trigger  string
	closed   bool
}

// NewDeleteConflict installs a real, initially one-shot deletion conflict.
// The owner DSN must address an isolated PostgreSQL database and own the target
// table in public. Table names are lowercase ASCII identifiers of at most 63
// bytes. The key is limited to 255 bytes. Other drivers are refused.
func NewDeleteConflict(ctx context.Context, driver, dsn, table string, key []byte) (_ DeleteConflict, err error) {
	bounded, cancel, err := fixtureContext(ctx)
	if err != nil {
		return nil, err
	}
	defer cancel()
	if driver != "postgresql" {
		return nil, database.ErrOpNotSupported
	}
	if !validDeleteTarget(table, key, AbortFirstDelete) {
		return nil, ErrInvalidFixture
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	suffix := hex.EncodeToString(nonce[:])
	connection, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, err
	}
	probe := &postgresDeleteConflict{
		db:       connection,
		table:    table,
		sequence: "fixture_del_seq_" + suffix,
		function: "fixture_del_fn_" + suffix,
		trigger:  "fixture_del_trg_" + suffix,
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, probe.Close())
		}
	}()
	if _, err = connection.ExecContext(bounded, fmt.Sprintf(`CREATE SEQUENCE public."%s" START WITH 1`, probe.sequence)); err != nil {
		return nil, err
	}
	if err = probe.Configure(bounded, key, AbortFirstDelete); err != nil {
		return nil, err
	}
	_, err = connection.ExecContext(bounded, fmt.Sprintf(`CREATE TRIGGER "%s" BEFORE DELETE ON public."%s" FOR EACH ROW EXECUTE FUNCTION public."%s"()`, probe.trigger, probe.table, probe.function))
	if err != nil {
		return nil, err
	}
	return probe, nil
}

func (p *postgresDeleteConflict) Configure(ctx context.Context, key []byte, mode DeleteConflictMode) error {
	if p == nil || p.closed || !validDeleteTarget(p.table, key, mode) {
		return ErrInvalidFixture
	}
	bounded, cancel, err := fixtureContext(ctx)
	if err != nil {
		return err
	}
	defer cancel()
	abort := "RAISE EXCEPTION 'test serialization abort' USING ERRCODE = '40001';"
	var action string
	switch mode {
	case AbortFirstDelete:
		action = fmt.Sprintf("IF nextval('public.%s'::regclass) = 1 THEN %s END IF;", p.sequence, abort)
	case AbortEveryDelete:
		action = fmt.Sprintf("PERFORM nextval('public.%s'::regclass); %s", p.sequence, abort)
	}
	statement := fmt.Sprintf(`CREATE OR REPLACE FUNCTION public."%s"() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $fixture$
BEGIN
 IF OLD.nkey = decode('%s','hex') THEN
  %s
 END IF;
 RETURN OLD;
END;
$fixture$`, p.function, hex.EncodeToString(key), action)
	_, err = p.db.ExecContext(bounded, statement)
	return err
}

func (p *postgresDeleteConflict) Attempts(ctx context.Context) (int64, error) {
	if p == nil || p.closed {
		return 0, ErrInvalidFixture
	}
	bounded, cancel, err := fixtureContext(ctx)
	if err != nil {
		return 0, err
	}
	defer cancel()
	var attempts int64
	err = p.db.QueryRowContext(bounded, fmt.Sprintf(`SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM public."%s"`, p.sequence)).Scan(&attempts)
	return attempts, err
}

func (p *postgresDeleteConflict) Release(ctx context.Context) error {
	if p == nil || p.closed {
		return ErrInvalidFixture
	}
	bounded, cancel, err := fixtureContext(ctx)
	if err != nil {
		return err
	}
	defer cancel()
	_, err = p.db.ExecContext(bounded, fmt.Sprintf(`DROP TRIGGER IF EXISTS "%s" ON public."%s"`, p.trigger, p.table))
	return err
}

func (p *postgresDeleteConflict) Close() error {
	if p == nil || p.closed {
		return nil
	}
	// Cleanup is independent of the failed or canceled request context.
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Second)
	defer cancel()
	var result error
	for _, statement := range []string{
		fmt.Sprintf(`DROP TRIGGER IF EXISTS "%s" ON public."%s"`, p.trigger, p.table),
		fmt.Sprintf(`DROP FUNCTION IF EXISTS public."%s"()`, p.function),
		fmt.Sprintf(`DROP SEQUENCE IF EXISTS public."%s"`, p.sequence),
	} {
		_, err := p.db.ExecContext(ctx, statement)
		result = errors.Join(result, err)
	}
	result = errors.Join(result, p.db.Close())
	p.closed = true
	return result
}
