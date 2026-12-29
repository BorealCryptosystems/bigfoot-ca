// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package mirror

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

type familyOpenMode uint8

const (
	familyOpenRuntime familyOpenMode = iota
	familyOpenReplace
	familyOpenInspect
)

func mirrorFamilySharedTables() [][]byte {
	return [][]byte{mirrorFamilyTable, signerBindingsTable}
}

func openFamilyStore(path string, mode familyOpenMode) (database.AtomicStore, error) {
	if mode == familyOpenRuntime {
		return openMirrorStore(path)
	}
	opened, err := nosql.New(nosql.BBoltDriver, path, nosql.WithFileOptions(database.FileOptions{
		ExistingOnly: true,
		ReadOnly:     mode == familyOpenInspect,
		LockTimeout:  time.Second,
	}))
	if err != nil {
		return nil, err
	}
	store, ok := opened.(database.AtomicStore)
	if !ok {
		return nil, errors.Join(database.ErrOpNotSupported, opened.Close())
	}
	return store, nil
}

// ReplaceFamilySigner prepares an explicit replacement on the existing current
// log, preserving all closed logs, their signatures and public identities.
// Stop every CA and mirror writer first. Before invoking this function, the CA
// operator must finish nonterminal completions on closed logs: this mirror
// cannot inspect the CA's issuance state. firstOrigin still names log one;
// expectedCurrent must match the observed current log and prevents retargeting.
//
// The new key, signature, immutable name binding and invalidation of the current
// public promotion commit together. PromotePublic must explicitly publish the
// new checkpoint before public use; historical promotions remain untouched.
// No CA record or client trust policy changes, and no network request is made.
// An uncertain result is observed with ReadPreparedFamilyCheckpoint, not replayed.
func ReplaceFamilySigner(ctx context.Context, logPath, statePath, firstOrigin, caName string,
	caPublic *mldsa.PublicKey, signer *cosign.Signer, last uint16, maxEntries uint64, maxBatch int,
	expectedCurrent uint16, previousName string, previousPublic *mldsa.PublicKey,
) (head checkpoint.State, signature cosign.Signature, err error) {
	if ctx == nil || previousPublic == nil || signer == nil || expectedCurrent == 0 {
		return head, signature, ErrReplica
	}
	if err := ctx.Err(); err != nil {
		return head, signature, err
	}
	f, err := openFamily(logPath, statePath, firstOrigin, caName, caPublic, signer,
		last, maxEntries, maxBatch, familyOpenReplace)
	if err != nil {
		return head, signature, err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	r := f.active
	if f.activeLog != expectedCurrent || r.publicName != previousName ||
		!bytes.Equal(r.publicKey.Bytes(), previousPublic.Bytes()) {
		return head, signature, ErrReplica
	}
	reader, err := f.Reader(expectedCurrent)
	if err != nil {
		return head, signature, err
	}
	if _, _, err := reader.PublicPrefix(); err != nil {
		return head, signature, err
	}
	binding := &familySignerReplacement{
		family:   f,
		number:   expectedCurrent,
		previous: encodeFamilyPublic(previousName, previousPublic),
	}
	// Only this offline path attaches the replacement signer to a reader whose
	// stored identity has first been matched to the authenticated previous key.
	r.signer = signer
	return r.adoptSignerBound(ctx, previousName, previousPublic, binding)
}

type familySignerReplacement struct {
	family   *Family
	number   uint16
	previous []byte
}

func (b *familySignerReplacement) check(tx database.ReadTransaction) error {
	identity, err := tx.Get(mirrorFamilyTable, familyIdentityKey)
	if err != nil || !bytes.Equal(identity, b.family.stateIdentity()) {
		return errors.Join(ErrReplica, err)
	}
	current, err := tx.Get(mirrorFamilyTable, familyCurrentKey)
	if err != nil || len(current) != 2 || binary.BigEndian.Uint16(current) != b.number {
		return errors.Join(ErrReplica, err)
	}
	public, err := tx.Get(metaBucket, familyPublicKey)
	if err != nil || !bytes.Equal(public, b.previous) {
		return errors.Join(ErrReplica, err)
	}
	return nil
}

func (b *familySignerReplacement) install(tx database.WriteTransaction, signer *cosign.Signer) error {
	if err := tx.Set(metaBucket, familyPublicKey, encodeFamilyPublic(signer.PublicName(), signer.Public())); err != nil {
		return err
	}
	return tx.Del(metaBucket, familyPublicPrefixKey)
}

// ReadPreparedFamilyCheckpoint observes a completed signer replacement using
// public keys alone. Both existing stores are opened read-only, and the exact
// current log, active key binding, complete head and signatures are checked.
// An empty prepared log returns no note. No key loading, creation, promotion,
// repair, signature or network request is performed. All writers must be stopped.
func ReadPreparedFamilyCheckpoint(ctx context.Context, logPath, statePath, firstOrigin, caName, mirrorName string,
	caPublic, mirrorPublic *mldsa.PublicKey, last uint16, maxEntries uint64, maxBatch int,
	expectedCurrent uint16,
) (note []byte, err error) {
	if expectedCurrent == 0 {
		return nil, ErrReplica
	}
	return readPreparedFamilyCheckpoint(ctx, logPath, statePath, firstOrigin, caName, mirrorName,
		caPublic, mirrorPublic, last, maxEntries, maxBatch, expectedCurrent, true)
}

// ReadCurrentPreparedFamilyCheckpoint observes the existing current journal
// selected by the authenticated family catalog. It has the same read-only
// checks as ReadPreparedFamilyCheckpoint, without a caller-supplied log number.
// The returned note names its journal; an empty current journal has no note.
// Stop all writers first. This observation does not authorize a metadata change.
func ReadCurrentPreparedFamilyCheckpoint(ctx context.Context, logPath, statePath, firstOrigin, caName, mirrorName string,
	caPublic, mirrorPublic *mldsa.PublicKey, last uint16, maxEntries uint64, maxBatch int,
) ([]byte, error) {
	return readPreparedFamilyCheckpoint(ctx, logPath, statePath, firstOrigin, caName, mirrorName,
		caPublic, mirrorPublic, last, maxEntries, maxBatch, 0, true)
}

// ReadFamilyCheckpoint reads the authenticated existing head of an explicitly
// selected current journal before a signer change. Unlike the prepared-result
// reader, it also accepts the original signer, whose identity is bound by the
// family catalog. It does not establish that a replacement was performed.
// Both stores are read-only and all writers must be stopped.
func ReadFamilyCheckpoint(ctx context.Context, logPath, statePath, firstOrigin, caName, mirrorName string,
	caPublic, mirrorPublic *mldsa.PublicKey, last uint16, maxEntries uint64, maxBatch int,
	expectedCurrent uint16,
) ([]byte, error) {
	if expectedCurrent == 0 {
		return nil, ErrReplica
	}
	return readPreparedFamilyCheckpoint(ctx, logPath, statePath, firstOrigin, caName, mirrorName,
		caPublic, mirrorPublic, last, maxEntries, maxBatch, expectedCurrent, false)
}

func readPreparedFamilyCheckpoint(ctx context.Context, logPath, statePath, firstOrigin, caName, mirrorName string,
	caPublic, mirrorPublic *mldsa.PublicKey, last uint16, maxEntries uint64, maxBatch int,
	expectedCurrent uint16, requireReplacement bool,
) (note []byte, err error) {
	if ctx == nil || mirrorPublic == nil || caName == mirrorName {
		return nil, ErrReplica
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if _, _, err := certificate.CosignerIdentities(caPublic, mirrorPublic); err != nil {
		return nil, err
	}
	f, err := openFamily(logPath, statePath, firstOrigin, caName, caPublic, nil,
		last, maxEntries, maxBatch, familyOpenInspect)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	r := f.active
	if expectedCurrent != 0 && f.activeLog != expectedCurrent || r.publicName != mirrorName ||
		!bytes.Equal(r.publicKey.Bytes(), mirrorPublic.Bytes()) {
		return nil, ErrReplica
	}
	err = r.state.View(ctx, mirrorFamilyLimits(), func(tx database.ReadTransaction) error {
		active, err := mirrorRecord(tx, metaBucket, activeSignerKey)
		if err != nil || requireReplacement && active == nil {
			return errors.Join(ErrReplica, err)
		}
		if err := checkActiveSigner(tx, mirrorName, mirrorPublic); err != nil {
			return err
		}
		pending, err := mirrorRecord(tx, metaBucket, pendingKey)
		if err != nil || pending != nil {
			return errors.Join(ErrReplica, err)
		}
		head, err := readState(tx, r.origin)
		if err != nil {
			return err
		}
		if head.Size == 0 {
			for _, key := range [][]byte{caSignatureKey, mirrorSignatureKey} {
				wire, err := mirrorRecord(tx, metaBucket, key)
				if err != nil || wire != nil {
					return errors.Join(ErrReplica, err)
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	head, err := r.State()
	if err != nil {
		return nil, err
	}
	stored, err := r.log.State()
	if err != nil || head != stored {
		return nil, errors.Join(ErrReplica, err)
	}
	if head.Size != 0 {
		note, err = r.CheckpointNote()
	}
	return note, errors.Join(err, ctx.Err())
}

// Keep scoped key updates and physical publication-view invalidation in the
// same existing nosql transaction. Receipt keys are never removed.
func (b *familySignerReplacement) modify(ctx context.Context, commit func(database.WriteTransaction) error) error {
	f := b.family
	return f.state.Modify(ctx, mirrorFamilyLimits(), func(physical database.WriteTransaction) error {
		return f.scope(f.state, physical, physical, b.number, mirrorFamilyTables(), func(_ database.ReadTransaction, scoped database.WriteTransaction) error {
			if err := commit(scoped); err != nil {
				return err
			}
			if f.fenced {
				return effect.InvalidateFamilyPublicSnapshot(physical, b.number)
			}
			return nil
		})
	})
}
