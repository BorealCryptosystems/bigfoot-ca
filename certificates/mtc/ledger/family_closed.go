// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

var noSQLFamilyLogs = []byte("mtc_family_logs")

// JSON base64 expansion plus the ML-DSA-44 public key and bounded metadata.
const maxFamilyClosedBytes = 2*maxPublishedCheckpointBytes + 8192

// ClosedFamilyLog preserves the exact final checkpoint and its original
// mirror key. It is public validation material, not a policy acceptance or
// permission to make a new signature with the historical key.
type ClosedFamilyLog struct {
	Version           uint8            `json:"version"`
	FamilyHash        [32]byte         `json:"familyHash"`
	Number            uint16           `json:"number"`
	State             checkpoint.State `json:"state"`
	MirrorID          []byte           `json:"mirrorId"`
	MirrorAlgorithm   string           `json:"mirrorAlgorithm"`
	MirrorPublic      []byte           `json:"mirrorPublic"`
	MirrorFingerprint [32]byte         `json:"mirrorFingerprint"`
	Note              []byte           `json:"note"`
}

func familyLogKey(number uint16) []byte {
	key := make([]byte, 2)
	binary.BigEndian.PutUint16(key, number)
	return key
}

func (f *NoSQLFamily) verifyClosed(record ClosedFamilyLog, number uint16, caPublic *mldsa.PublicKey) error {
	if f == nil || caPublic == nil || caPublic.Parameters().String() != "ML-DSA-44" ||
		sha256.Sum256(caPublic.Bytes()) != f.config.CAPublicHash ||
		record.Version != 1 || record.Number != number || number == 0 || number > f.config.Last ||
		record.FamilyHash != f.identity.Hash || record.State.Size != f.config.Capacity ||
		record.MirrorAlgorithm != "ML-DSA-44" ||
		len(record.Note) == 0 || len(record.Note) > maxPublishedCheckpointBytes-stateBytes ||
		sha256.Sum256(record.MirrorPublic) != record.MirrorFingerprint {
		return ErrCorrupt
	}
	origin, err := certificate.LogOrigin(f.config.CAID, number)
	if err != nil || record.State.Origin != origin {
		return errors.Join(ErrCorrupt, err)
	}
	caName, err := certificate.Name(f.config.CAID)
	if err != nil {
		return err
	}
	mirrorName, err := certificate.Name(record.MirrorID)
	if err != nil || mirrorName == caName || bytes.Equal(caPublic.Bytes(), record.MirrorPublic) {
		return errors.Join(ErrCorrupt, err)
	}
	mirrorPublic, err := mldsa.NewPublicKey(mldsa.MLDSA44(), record.MirrorPublic)
	if err != nil {
		return err
	}
	for _, signer := range []struct {
		name string
		key  *mldsa.PublicKey
	}{{caName, caPublic}, {mirrorName, mirrorPublic}} {
		state, _, err := cosign.ParseCheckpointNote(record.Note, origin, signer.name, signer.key)
		if err != nil || state != record.State {
			return errors.Join(ErrCorrupt, err)
		}
	}
	return nil
}

// Closed reads and verifies an immutable historical entry. It never selects
// the configured current mirror key, changes trust or refreshes the old note.
func (f *NoSQLFamily) Closed(ctx context.Context, number uint16, caPublic *mldsa.PublicKey) (ClosedFamilyLog, error) {
	state, _, err := f.read(ctx)
	if err != nil {
		return ClosedFamilyLog{}, err
	}
	if number == 0 || number >= state.current {
		return ClosedFamilyLog{}, ErrCorrupt
	}
	raw, err := f.reader.GetBoundedContext(ctx, noSQLFamilyLogs, familyLogKey(number), maxFamilyClosedBytes)
	if err != nil {
		return ClosedFamilyLog{}, err
	}
	var record ClosedFamilyLog
	if err := json.Unmarshal(raw, &record); err != nil {
		return ClosedFamilyLog{}, errors.Join(ErrCorrupt, err)
	}
	canonical, err := json.Marshal(record)
	if err != nil || !bytes.Equal(raw, canonical) {
		return ClosedFamilyLog{}, errors.Join(ErrCorrupt, err)
	}
	if err := f.verifyClosed(record, number, caPublic); err != nil {
		return ClosedFamilyLog{}, err
	}
	return record, ctx.Err()
}
