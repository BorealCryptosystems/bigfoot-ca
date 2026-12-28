// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package mirror

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

// ReadPreparedCheckpoint observes a completed signer replacement with only
// public keys. All writers must be stopped. It opens the existing mirror state
// read-only and never loads a private key, signs, initializes or replays an
// operation. An empty prepared log returns empty bytes. The signed observation
// does not replace comparison with the CA's exact journal head before a change.
func ReadPreparedCheckpoint(ctx context.Context, statePath, origin, caName, mirrorName string,
	caPublic, mirrorPublic *mldsa.PublicKey,
) (note []byte, err error) {
	if ctx == nil || statePath == "" || caName == mirrorName {
		return nil, ErrReplica
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if _, _, err := certificate.CosignerIdentities(caPublic, mirrorPublic); err != nil {
		return nil, ErrReplica
	}
	store, err := nosql.OpenLocalKeyspace(nosql.BBoltDriver, filepath.Dir(statePath), nosql.LocalKeyspaceOptions{
		FileName: filepath.Base(statePath), Table: metaBucket,
		ExistingOnly: true, ReadOnly: true, LockTimeout: time.Second,
	})
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, store.Close()) }()
	err = store.View(ctx, database.TransactionLimits{MaxKeyBytes: 32, MaxValueBytes: signatureBytes}, func(tx database.ReadTransaction) error {
		storedOrigin, err := mirrorRecord(tx, metaBucket, originKey)
		if err != nil || !bytes.Equal(storedOrigin, []byte(origin)) {
			return errors.Join(ErrReplica, err)
		}
		active, err := mirrorRecord(tx, metaBucket, activeSignerKey)
		if err != nil || active == nil {
			return errors.Join(ErrReplica, err)
		}
		if err := checkActiveSigner(tx, mirrorName, mirrorPublic); err != nil {
			return err
		}
		pending, err := mirrorRecord(tx, metaBucket, pendingKey)
		if err != nil || pending != nil {
			return errors.Join(ErrReplica, err)
		}
		head, err := readState(tx, origin)
		if err != nil {
			return err
		}
		var lines []byte
		for _, signer := range []struct {
			name   string
			key    []byte
			public *mldsa.PublicKey
		}{
			{name: caName, key: caSignatureKey, public: caPublic},
			{name: mirrorName, key: mirrorSignatureKey, public: mirrorPublic},
		} {
			wire, err := mirrorRecord(tx, metaBucket, signer.key)
			if err != nil {
				return err
			}
			if head.Size == 0 {
				if wire != nil {
					return ErrReplica
				}
				continue
			}
			signature, err := decodeSignature(signer.name, wire)
			if err != nil || signature.Timestamp == 0 ||
				cosign.Verify(signer.public, signature, origin, 0, head.Size, head.Root) != nil {
				return ErrReplica
			}
			line, err := cosign.NoteLine(signer.name, signer.public.Bytes(), signature.Timestamp, signature.Bytes)
			if err != nil {
				return err
			}
			lines = append(lines, line...)
		}
		if head.Size == 0 {
			return nil
		}
		text, err := cosign.NoteText(origin, head.Size, head.Root)
		if err != nil {
			return err
		}
		note = append(append(text, '\n'), lines...)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return note, nil
}
