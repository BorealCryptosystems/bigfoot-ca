// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"hash"
	"io"
	"math"

	"github.com/google/uuid"
)

// A physical value is always bounded by maxRecord. Small JSON values keep
// their original representation. A zero byte cannot start legacy JSON.
// A manifest has constant size: the page keys are implicit in ID and count.
const objectPageBytes = 256 << 10
const objectTag = "\x00BFO1"

type objectManifest struct {
	ID     uuid.UUID
	Pages  uint64
	Length uint64
	SHA256 Digest
}

func (m objectManifest) valid() bool {
	return validID(m.ID) && m.Length > objectPageBytes && m.Length <= math.MaxInt64 &&
		m.Pages == (m.Length-1)/objectPageBytes+1 && present(m.SHA256)
}

func decodeObjectManifest(raw []byte) (objectManifest, error) {
	var m objectManifest
	data, ok := bytes.CutPrefix(raw, []byte(objectTag))
	if !ok || len(raw) > maxRecord || canonical(data, &m) != nil || !m.valid() {
		return objectManifest{}, ErrStore
	}
	return m, nil
}

// Each registry owns its NoSQL table. Staged output has a separate random
// namespace, never selected by a user or by an unauthenticated manifest.
func stageKey(id uuid.UUID) []byte          { return encode([]byte("object-stage"), id[:]) }
func pageKey(id uuid.UUID, n uint64) []byte { return encode([]byte("object-page"), id[:], number(n)) }
func ownerKey(id uuid.UUID) []byte          { return encode([]byte("object-owner"), id[:]) }

func hashJSON(domain string, value any) (Digest, error) {
	h := sha256.New()
	io.WriteString(h, domain)
	if err := jsonv2.MarshalWrite(h, value, json.DefaultOptionsV1()); err != nil {
		return Digest{}, ErrInvalid
	}
	return Digest(h.Sum(nil)), nil
}

type objectReader struct {
	tx        transaction
	m         objectManifest
	remaining []byte
	next      uint64
	digest    hash.Hash
}

func (r *objectReader) Read(out []byte) (int, error) {
	if len(out) == 0 {
		return 0, nil
	}
	if len(r.remaining) == 0 {
		if r.next == r.m.Pages {
			if Digest(r.digest.Sum(nil)) != r.m.SHA256 || requireAbsent(r.tx, pageKey(r.m.ID, r.next)) != nil {
				return 0, ErrStore
			}
			return 0, io.EOF
		}
		page, err := r.tx.get(pageKey(r.m.ID, r.next))
		length := min(uint64(objectPageBytes), r.m.Length-r.next*objectPageBytes)
		if err != nil || uint64(len(page)) != length {
			return 0, ErrStore
		}
		r.remaining = page
		r.digest.Write(page)
		r.next++
	}
	n := copy(out, r.remaining)
	r.remaining = r.remaining[n:]
	return n, nil
}

// The reader and all pages it borrows remain local to the same snapshot.
// A caller must read through EOF and discard tentative results on error.
func openObject(tx transaction, key []byte) (io.Reader, Digest, error) {
	raw, err := tx.get(key)
	if err != nil {
		return nil, Digest{}, err
	}
	if len(raw) == 0 || len(raw) > maxRecord {
		return nil, Digest{}, ErrStore
	}
	if raw[0] != 0 {
		return bytes.NewReader(raw), sha256.Sum256(raw), nil
	}
	m, err := decodeObjectManifest(raw)
	if err != nil {
		return nil, Digest{}, err
	}
	owner, err := tx.get(ownerKey(m.ID))
	if err != nil || !bytes.Equal(owner, key) || requireAbsent(tx, stageKey(m.ID)) != nil {
		return nil, Digest{}, ErrStore
	}
	return &objectReader{tx: tx, m: m, digest: sha256.New()}, m.SHA256, nil
}

func readObject[T any](tx transaction, key []byte) (T, error) {
	var zero, v T
	r, want, err := openObject(tx, key)
	if err != nil {
		return zero, err
	}
	if err = jsonv2.UnmarshalRead(r, &v, json.DefaultOptionsV1()); err != nil {
		return zero, ErrStore
	}
	got, err := hashJSON("", &v)
	if err != nil || got != want {
		return zero, ErrStore
	}
	return v, nil
}

// Only compatibility APIs that actually return the serialized document
// need a byte slice. No manifest-controlled allocation occurs before reads.
func objectBytes(tx transaction, key []byte) ([]byte, error) {
	r, _, err := openObject(tx, key)
	if err != nil {
		return nil, err
	}
	b, err := io.ReadAll(r)
	if err != nil {
		return nil, ErrStore
	}
	return b, nil
}

// stagedObject tracks unpublished pages. Publishing the owner and deleting
// this marker are part of the caller's final atomic visibility change.
type stagedObject struct {
	Pages uint64
	Base  Revision
}

type preparedObject struct {
	store    *Store
	ctx      context.Context
	manifest objectManifest
	buf      []byte
	sum      hash.Hash
}

func (p *preparedObject) Write(b []byte) (int, error) {
	n := len(b)
	if uint64(n) > math.MaxInt64-p.manifest.Length {
		return 0, ErrInvalid
	}
	p.sum.Write(b)
	p.manifest.Length += uint64(n)
	for len(b) > 0 {
		if len(p.buf) == objectPageBytes {
			if err := p.flush(); err != nil {
				return n - len(b), err
			}
		}
		take := min(len(b), objectPageBytes-len(p.buf))
		p.buf = append(p.buf, b[:take]...)
		b = b[take:]
	}
	return n, nil
}

func (p *preparedObject) flush() error {
	m := &p.manifest
	if m.Pages == 0 {
		var err error
		m.ID, err = uuid.NewRandom()
		if err != nil {
			return ErrStore
		}
		if err = p.store.cleanObjectStages(p.ctx, false); err != nil {
			return err
		}
	}
	err := p.store.decision(p.ctx, func(tx transaction) error {
		key := stageKey(m.ID)
		var stage stagedObject
		if m.Pages == 0 {
			if requireAbsent(tx, key) != nil || requireAbsent(tx, ownerKey(m.ID)) != nil {
				return ErrConflict
			}
			head, err := p.store.stageBase(tx)
			if err != nil {
				return err
			}
			stage.Base = head
		} else {
			v, err := read[stagedObject](tx, key)
			if err != nil || v.Pages != m.Pages {
				return ErrConflict
			}
			stage = v
		}
		if err := immutableBytes(tx, pageKey(m.ID, m.Pages), p.buf); err != nil {
			return err
		}
		stage.Pages++
		return write(tx, key, stage)
	})
	if err != nil {
		return err
	}
	m.Pages++
	p.buf = p.buf[:0]
	return nil
}

func (s *Store) stageObject(ctx context.Context, producer func(io.Writer) error) (*preparedObject, error) {
	if s == nil || ctx == nil || producer == nil {
		return nil, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p := &preparedObject{store: s, ctx: ctx, sum: sha256.New()}
	err := producer(p)
	if err == nil && p.manifest.Length == 0 {
		err = ErrInvalid
	}
	if err == nil && p.manifest.Pages > 0 && len(p.buf) > 0 {
		err = p.flush()
	}
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		return nil, errors.Join(err, p.discard())
	}
	p.manifest.SHA256 = Digest(p.sum.Sum(nil))
	return p, nil
}

func (s *Store) stageJSON(ctx context.Context, value any) (*preparedObject, error) {
	return s.stageObject(ctx, func(w io.Writer) error {
		return jsonv2.MarshalWrite(w, value, json.DefaultOptionsV1())
	})
}

func (s *Store) stageBytes(ctx context.Context, b []byte) (*preparedObject, error) {
	return s.stageObject(ctx, func(w io.Writer) error {
		_, err := w.Write(b)
		return err
	})
}

// publish validates a complete immutable sequence before making it visible.
// The caller can atomically attach other decisions in the same transaction.
// Concurrent equivalent preparations keep the first committed representation.
func (p *preparedObject) publish(tx transaction, key []byte) error {
	if p == nil || len(key) == 0 {
		return ErrInvalid
	}
	if err := p.ctx.Err(); err != nil {
		return err
	}
	r, got, err := openObject(tx, key)
	if err == nil {
		if got != p.manifest.SHA256 {
			return ErrConflict
		}
		_, err = io.Copy(io.Discard, r)
		return err
	}
	if err != ErrMissing {
		return err
	}
	m := p.manifest
	if m.Pages == 0 {
		if sha256.Sum256(p.buf) != m.SHA256 {
			return ErrStore
		}
		return immutableBytes(tx, key, p.buf)
	}
	stage, err := read[stagedObject](tx, stageKey(m.ID))
	if err != nil || !m.valid() || stage.Pages != m.Pages {
		return ErrStore
	}
	if _, err = io.Copy(io.Discard, &objectReader{tx: tx, m: m, digest: sha256.New()}); err != nil {
		return err
	}
	if err = p.ctx.Err(); err != nil {
		return err
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return ErrStore
	}
	if err = immutableBytes(tx, ownerKey(m.ID), key); err != nil {
		return err
	}
	if tx.del(stageKey(m.ID)) != nil {
		return ErrStore
	}
	return immutableBytes(tx, key, append([]byte(objectTag), raw...))
}

// Cleanup runs only outside a transaction. The atomic owner/marker check
// also protects a successfully committed object after an uncertain response.
func (p *preparedObject) discard() error {
	if p == nil || !validID(p.manifest.ID) {
		return nil
	}
	return p.store.deleteStagedObject(p.manifest.ID)
}

func (p *preparedObject) finish(err error) error {
	if cleanup := p.discard(); cleanup != nil {
		return errors.Join(err, cleanup)
	}
	return err
}

func (s *Store) deleteStagedObject(id uuid.UUID) error {
	return s.decision(context.Background(), func(tx transaction) error {
		stage, err := read[stagedObject](tx, stageKey(id))
		if err == ErrMissing {
			return nil
		}
		if err != nil || !validCounter(stage.Pages) || requireAbsent(tx, ownerKey(id)) != nil {
			return ErrStore
		}
		for i := range stage.Pages {
			key := pageKey(id, i)
			if _, err = tx.get(key); err != nil || tx.del(key) != nil {
				return ErrStore
			}
		}
		if tx.del(stageKey(id)) != nil {
			return ErrStore
		}
		return nil
	})
}

func (s *Store) stageBase(tx transaction) (Revision, error) {
	v, err := read[Revision](tx, s.config.index("active-revision"))
	if err == ErrMissing {
		return Revision{Number: s.config.Revision}, nil
	}
	if err != nil || !validCounter(v.Number) || !present(v.Candidate) {
		return Revision{}, ErrStore
	}
	return v, nil
}

// On exclusive local open all unfinished preparations belong to a prior
// owner. Concurrent stores may only collect stages based on older revisions.
func (s *Store) cleanObjectStages(ctx context.Context, exclusive bool) error {
	var ids []uuid.UUID
	err := s.run(false, func(tx transaction) error {
		head, err := s.stageBase(tx)
		if err != nil {
			return err
		}
		return tx.walkPrefix(encode([]byte("object-stage")), func(k, v []byte) error {
			var stage stagedObject
			fields, err := decode(k, 2)
			if err != nil || len(fields[1]) != 16 || canonical(v, &stage) != nil || !validCounter(stage.Pages) {
				return ErrStore
			}
			if exclusive || stage.Base.Number < head.Number {
				ids = append(ids, uuid.UUID(fields[1]))
			}
			return ctx.Err()
		})
	})
	if err != nil {
		return err
	}
	for _, id := range ids {
		if err = ctx.Err(); err != nil {
			return err
		}
		if err = s.deleteStagedObject(id); err != nil {
			return err
		}
	}
	return nil
}
