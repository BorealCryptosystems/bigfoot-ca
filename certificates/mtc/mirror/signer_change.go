// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package mirror

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/smallstep/nosql/database"
)

var signerBindingsTable = []byte("mirror-signers-v1")
var activeSignerKey = []byte("active-signer-v1")

// ReplaceSigner explicitly replaces the active cosigner of an existing replica.
// Stop all its writers, configure the new signer, and supply the
// previous name and public key from independently authenticated configuration.
// The CA identity, log, entries, roots and effect receipts are retained. The
// latest signature is replaced only after both old signatures and the complete
// local head have been verified. A changed key requires a different name, and
// a previously bound name cannot be assigned another key.
//
// This local SDK operation makes no network call and grants no CA authorization.
// Configure the CA and clients separately with the new approved identity. The
// result is the unchanged head and its new signature; an empty log has no valid
// MTC subtree to sign and returns a zero signature. On error, do not infer that
// a storage commit did not occur. Inspect the configured replica before acting.
func ReplaceSigner(ctx context.Context, logPath, statePath, origin, caName string,
	caPublic *mldsa.PublicKey, signer *cosign.Signer, maxEntries uint64, maxBatch int,
	previousName string, previousPublic *mldsa.PublicKey,
) (state checkpoint.State, signature cosign.Signature, err error) {
	if ctx == nil || previousPublic == nil {
		return state, signature, ErrReplica
	}
	if err := ctx.Err(); err != nil {
		return state, signature, err
	}
	for _, path := range []string{logPath, statePath} {
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() {
			return state, signature, errors.Join(ErrReplica, err)
		}
	}
	r, err := openReplica(logPath, statePath, origin, caName, caPublic, signer,
		maxEntries, maxBatch, previousName, previousPublic)
	if err != nil {
		return state, signature, err
	}
	defer func() { err = errors.Join(err, r.Close()) }()
	return r.adoptSigner(ctx, previousName, previousPublic)
}

func (r *Replica) adoptSigner(ctx context.Context, previousName string, previousPublic *mldsa.PublicKey) (
	checkpoint.State, cosign.Signature, error,
) {
	return r.adoptSignerBound(ctx, previousName, previousPublic, nil)
}

func (r *Replica) adoptSignerBound(ctx context.Context, previousName string, previousPublic *mldsa.PublicKey,
	family *familySignerReplacement,
) (checkpoint.State, cosign.Signature, error) {
	if r == nil || r.state == nil || r.log == nil || r.signer == nil || ctx == nil ||
		previousPublic == nil || previousPublic.Parameters().String() != "ML-DSA-44" ||
		previousName == r.caName || r.signer.PublicName() == r.caName ||
		bytes.Equal(previousPublic.Bytes(), r.caPublic.Bytes()) ||
		previousName == r.signer.PublicName() {
		return checkpoint.State{}, cosign.Signature{}, ErrReplica
	}
	if _, err := cosign.KeyID(previousName, previousPublic.Bytes()); err != nil {
		return checkpoint.State{}, cosign.Signature{}, ErrReplica
	}
	if err := ctx.Err(); err != nil {
		return checkpoint.State{}, cosign.Signature{}, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	head, err := r.log.State()
	if err != nil {
		return checkpoint.State{}, cosign.Signature{}, err
	}
	root, err := r.log.RootAt(head.Size)
	if err != nil || root != head.Root {
		return checkpoint.State{}, cosign.Signature{}, errors.Join(ErrReplica, err)
	}
	limits := database.TransactionLimits{MaxKeyBytes: 32, MaxValueBytes: signatureBytes}
	if family != nil {
		limits.MaxValueBytes = 65535
	}
	var oldCA, oldMirror, oldActive []byte
	readCurrent := func(tx database.ReadTransaction) error {
		if family != nil {
			if err := family.check(tx); err != nil {
				return err
			}
		}
		state, err := readState(tx, r.origin)
		if err != nil || state != head {
			return ErrReplica
		}
		pending, err := mirrorRecord(tx, metaBucket, pendingKey)
		if err != nil || pending != nil {
			return ErrReplica
		}
		ca, err := mirrorRecord(tx, metaBucket, caSignatureKey)
		if err != nil {
			return err
		}
		mirror, err := mirrorRecord(tx, metaBucket, mirrorSignatureKey)
		if err != nil {
			return err
		}
		active, err := mirrorRecord(tx, metaBucket, activeSignerKey)
		if err != nil {
			return err
		}
		nameHash := sha256.Sum256([]byte(previousName))
		if active != nil && !bytes.Equal(active, nameHash[:]) {
			return ErrReplica
		}
		if state.Size == 0 {
			if ca != nil || mirror != nil {
				return ErrReplica
			}
		} else {
			caSignature, caErr := decodeSignature(r.caName, ca)
			prior, priorErr := decodeSignature(previousName, mirror)
			now := time.Now().Unix()
			if caErr != nil || priorErr != nil || now <= 0 ||
				caSignature.Timestamp == 0 || prior.Timestamp == 0 ||
				caSignature.Timestamp > uint64(now) || prior.Timestamp > uint64(now) ||
				cosign.Verify(r.caPublic, caSignature, r.origin, 0, state.Size, state.Root) != nil ||
				cosign.Verify(previousPublic, prior, r.origin, 0, state.Size, state.Root) != nil {
				return ErrReplica
			}
		}
		if err := checkSignerBinding(tx, previousName, previousPublic); err != nil {
			return err
		}
		if err := checkSignerBinding(tx, r.signer.PublicName(), r.signer.Public()); err != nil {
			return err
		}
		oldCA, oldMirror, oldActive = bytes.Clone(ca), bytes.Clone(mirror), bytes.Clone(active)
		return nil
	}
	if err := r.state.View(ctx, limits, readCurrent); err != nil {
		return checkpoint.State{}, cosign.Signature{}, err
	}
	var signature cosign.Signature
	if head.Size != 0 {
		signature, err = r.signer.Sign(r.origin, uint64(time.Now().Unix()), 0, head.Size, head.Root)
		if err != nil {
			return checkpoint.State{}, cosign.Signature{}, err
		}
	}
	commit := func(tx database.WriteTransaction) error {
		// Compare the inputs observed before signing. No database transaction
		// is held while invoking the configured signer.
		ca, mirror, active := oldCA, oldMirror, oldActive
		if err := readCurrent(tx); err != nil || !bytes.Equal(ca, oldCA) ||
			!bytes.Equal(mirror, oldMirror) || !bytes.Equal(active, oldActive) {
			return errors.Join(ErrReplica, err)
		}
		if err := tx.CreateTable(signerBindingsTable); err != nil {
			return err
		}
		for _, binding := range []struct {
			name   string
			public *mldsa.PublicKey
		}{
			{name: previousName, public: previousPublic},
			{name: r.signer.PublicName(), public: r.signer.Public()},
		} {
			id := sha256.Sum256([]byte(binding.name))
			key := sha256.Sum256(binding.public.Bytes())
			if err := tx.Set(signerBindingsTable, id[:], key[:]); err != nil {
				return err
			}
		}
		id := sha256.Sum256([]byte(r.signer.PublicName()))
		if err := tx.Set(metaBucket, activeSignerKey, id[:]); err != nil {
			return err
		}
		if family != nil {
			if err := family.install(tx, r.signer); err != nil {
				return err
			}
		}
		if head.Size == 0 {
			return nil
		}
		return tx.Set(metaBucket, mirrorSignatureKey, encodeSignature(signature))
	}
	if family != nil {
		err = family.modify(ctx, commit)
	} else {
		err = r.state.Modify(ctx, limits, commit)
	}
	if err != nil {
		return checkpoint.State{}, cosign.Signature{}, err
	}
	r.refresh = nil
	return head, signature, nil
}

func checkSignerBinding(tx database.ReadTransaction, name string, public *mldsa.PublicKey) error {
	exists, err := tx.TableExists(signerBindingsTable)
	if err != nil || !exists {
		return err
	}
	id := sha256.Sum256([]byte(name))
	key := sha256.Sum256(public.Bytes())
	stored, err := tx.Get(signerBindingsTable, id[:])
	if database.IsErrNotFound(err) {
		return nil
	}
	if err != nil || !bytes.Equal(stored, key[:]) {
		return errors.Join(ErrReplica, err)
	}
	return nil
}

func checkActiveSigner(tx database.ReadTransaction, name string, public *mldsa.PublicKey) error {
	active, err := mirrorRecord(tx, metaBucket, activeSignerKey)
	if err != nil || active == nil {
		return err
	}
	if public == nil {
		return ErrReplica
	}
	id := sha256.Sum256([]byte(name))
	key := sha256.Sum256(public.Bytes())
	stored, err := tx.Get(signerBindingsTable, id[:])
	if err != nil || !bytes.Equal(active, id[:]) || !bytes.Equal(stored, key[:]) {
		return errors.Join(ErrReplica, err)
	}
	return nil
}
