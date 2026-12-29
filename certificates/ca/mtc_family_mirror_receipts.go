// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"strconv"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/worker"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/smallstep/nosql/database"
)

func addMTCSharedMirrorReplacement(store *db.DB, tx *database.Tx, role []byte,
	previous, next *config.MTCConfig, head checkpoint.State, oldNote, note []byte,
) error {
	if head.Size == 0 {
		return nil
	}
	record, found, err := store.ReadMTCSQLConfirmedCheckpointForOrigin(authorityRoleTable, head.Origin)
	if err != nil || !found || record.Size != head.Size || record.Root != head.Root {
		return errMTCSQLCheckpointProof
	}
	var digests [3][32]byte
	for i, item := range []struct{ id, key, note []byte }{
		{previous.CAID, previous.CAPublic, oldNote},
		{previous.MirrorID, previous.MirrorPublic, oldNote},
		{next.MirrorID, next.MirrorPublic, note},
	} {
		name, err := certificate.Name(item.id)
		if err != nil {
			return err
		}
		key, err := mldsa.NewPublicKey(mldsa.MLDSA44(), item.key)
		if err != nil {
			return err
		}
		state, signature, err := cosign.ParseCheckpointNote(item.note, head.Origin, name, key)
		if err != nil || state != head {
			return errMTCSQLCheckpointProof
		}
		digests[i], err = cosign.SignatureDigest(signature)
		if err != nil {
			return err
		}
		if i == 0 {
			state, current, err := cosign.ParseCheckpointNote(note, head.Origin, name, key)
			if err != nil || state != head {
				return errMTCSQLCheckpointProof
			}
			digest, err := cosign.SignatureDigest(current)
			if err != nil || digest != digests[0] {
				return errMTCSQLCheckpointProof
			}
		}
	}
	if record.CASignatureDigest != digests[0] || record.MirrorSignatureDigest != digests[1] {
		return errMTCSQLCheckpointProof
	}
	return store.AddMTCSQLMirrorReplacement(tx, authorityRoleTable, role, record, digests[2])
}

// A completed effect retains its original signer. An offline authorized
// replacement records that public key with an exact coverage bound. This
// lookup authenticates only that immutable receipt, never new issuance or a
// relying party's trust policy. The current checkpoint is independently
// verified against the current key and the atomically replaced confirmation.
func mtcOriginalMirrorReceipt(ctx context.Context, journal worker.Log, head checkpoint.State,
	wire []byte, name string, key *mldsa.PublicKey, current cosign.Signature,
) (string, *mldsa.PublicKey, cosign.Signature, error) {
	var receipt sqlMirrorEffectResponse
	if !canonicalMTCSQLReceipt(wire, &receipt) {
		return "", nil, cosign.Signature{}, errMTCSQLCheckpointProof
	}
	if receipt.Signature.Name == name {
		return name, key, current, nil
	}
	id, err := mtcMirrorIDFromName(receipt.Signature.Name)
	reader, ok := journal.(interface {
		HistoricalMirror(context.Context, []byte) (ledger.HistoricalMirror, bool, error)
	})
	if err != nil || !ok {
		return "", nil, cosign.Signature{}, errMTCSQLCheckpointProof
	}
	historical, found, err := reader.HistoricalMirror(ctx, id)
	if err != nil || !found || historical.Through < head.Size {
		return "", nil, cosign.Signature{}, errMTCSQLCheckpointProof
	}
	public, err := mldsa.NewPublicKey(mldsa.MLDSA44(), historical.Public)
	if err != nil {
		return "", nil, cosign.Signature{}, err
	}
	return receipt.Signature.Name, public, receipt.Signature, nil
}

func mtcMirrorIDFromName(name string) ([]byte, error) {
	const prefix = "oid/1.3.6.1.4.1."
	if !strings.HasPrefix(name, prefix) || len(name) > 256 {
		return nil, errMTCSQLCheckpointProof
	}
	var id []byte
	for _, arc := range strings.Split(strings.TrimPrefix(name, prefix), ".") {
		value, err := strconv.ParseUint(arc, 10, 64)
		if err != nil || strconv.FormatUint(value, 10) != arc {
			return nil, errMTCSQLCheckpointProof
		}
		var encoded [10]byte
		i := len(encoded) - 1
		encoded[i] = byte(value & 127)
		for value >>= 7; value != 0; value >>= 7 {
			i--
			encoded[i] = byte(value&127) | 128
		}
		id = append(id, encoded[i:]...)
		if len(id) > 32 {
			return nil, errMTCSQLCheckpointProof
		}
	}
	canonical, err := certificate.Name(id)
	if err != nil || canonical != name {
		return nil, errMTCSQLCheckpointProof
	}
	return id, nil
}
