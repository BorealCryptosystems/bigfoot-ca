// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"time"

	"github.com/smallstep/nosql/database"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

const LandmarkEffectKind byte = 13

var landmarkEffectsBucket = []byte("landmark-effects-v2")

type landmarkEffectInput struct {
	Origin         string
	Proposal       landmarkProposal
	Cadence        time.Duration
	MaxLifetime    time.Duration
	MaxScanEntries uint64
}

type landmarkEffectReceipt struct {
	Version int
	Claim   effect.Claim
	Input   landmarkEffectInput
}

func (j *Journal) landmarkClaim(generation uint64,
	input landmarkEffectInput,
) (effect.Claim, error) {
	if generation == 0 || input.Origin != j.origin ||
		input.Proposal.Next.Number != input.Proposal.Previous.Number+1 ||
		input.Proposal.Next.Size != input.Proposal.Published.Size ||
		input.Proposal.Next.AllocatedAt <= 0 ||
		input.MaxScanEntries == 0 {
		return effect.Claim{}, effect.ErrInvalid
	}
	digest, err := effect.PayloadDigest(LandmarkEffectKind, input)
	if err != nil {
		return effect.Claim{}, err
	}
	// The ID excludes the allocation time. A different result for one tree
	// boundary must conflict instead of claiming a second allocation.
	identity := struct {
		Origin   string
		Previous Landmark
		Size     uint64
		Root     merkle.Hash
	}{input.Origin, input.Proposal.Previous, input.Proposal.Published.Size,
		input.Proposal.Published.Root}
	wire, err := json.Marshal(identity)
	if err != nil {
		return effect.Claim{}, err
	}
	hash := sha256.New()
	_, _ = hash.Write([]byte("bigfoot-ca/mtc-landmark-effect-id/v2\x00"))
	_, _ = hash.Write(wire)
	var id [32]byte
	copy(id[:], hash.Sum(nil))
	return effect.Claim{
		Generation: generation,
		ID:         id,
		Digest:     digest,
		Kind:       LandmarkEffectKind,
	}, nil
}

func (j *Journal) readLandmarkReceipt(tx database.ReadTransaction,
	latest Landmark,
) (landmarkEffectReceipt, []byte, error) {
	if latest.Number == 0 {
		return landmarkEffectReceipt{}, nil, nil
	}
	bucket := landmarkEffectsBucket
	landmarks := landmarksBucket
	sizes := landmarkSizesBucket
	intervals := publishedIntervalsBucket
	nodes := nodesBucket
	if tableErr := requireJournalTables(tx, bucket, landmarks); tableErr != nil {
		return landmarkEffectReceipt{}, nil, tableErr
	}
	if tableErr := requireJournalTables(tx, sizes, intervals, nodes); tableErr != nil {
		return landmarkEffectReceipt{}, nil, tableErr
	}
	key := indexKey(latest.Number)
	wire, wireErr := journalRecord(tx, bucket, key[:])
	if wireErr != nil {
		return landmarkEffectReceipt{}, nil, wireErr
	}
	if len(wire) == 0 || len(wire) > 4096 {
		return landmarkEffectReceipt{}, nil, ErrCorrupt
	}
	var receipt landmarkEffectReceipt
	if json.Unmarshal(wire, &receipt) != nil || receipt.Version != 2 ||
		receipt.Input.Proposal.Next != latest ||
		receipt.Input.Proposal.Previous.Number+1 != latest.Number ||
		receipt.Input.Proposal.Previous.Size >= latest.Size ||
		receipt.Input.Proposal.Previous.Expires > latest.Expires ||
		receipt.Input.Cadence < time.Second ||
		receipt.Input.MaxLifetime < time.Second {
		return landmarkEffectReceipt{}, nil, ErrCorrupt
	}
	priorKey := indexKey(latest.Number - 1)
	priorLandmarkRecord, priorLandmarkRecordErr := journalRecord(tx, landmarks, priorKey[:])
	if priorLandmarkRecordErr != nil {
		return landmarkEffectReceipt{}, nil, priorLandmarkRecordErr
	}
	prior, err := decodeLandmark(latest.Number-1,
		priorLandmarkRecord)
	if err != nil || prior != receipt.Input.Proposal.Previous {
		return landmarkEffectReceipt{}, nil, errors.Join(err, ErrCorrupt)
	}
	published, err := decodePublished(tx)
	if err != nil || published.Size < latest.Size {
		return landmarkEffectReceipt{}, nil, errors.Join(err, ErrCorrupt)
	}
	// The size must be a real published boundary, and its persisted Merkle
	// prefix must still have the exact root claimed by the receipt.
	sizeKey := indexKey(latest.Size)
	numberKey := indexKey(latest.Number)
	sizeRecord, sizeRecordErr := journalRecord(tx, sizes, sizeKey[:])
	if sizeRecordErr != nil {
		return landmarkEffectReceipt{}, nil, sizeRecordErr
	}
	if !bytes.Equal(sizeRecord, numberKey[:]) {
		return landmarkEffectReceipt{}, nil, ErrCorrupt
	}
	start, startErr := journalRecord(tx, intervals, sizeKey[:])
	if startErr != nil {
		return landmarkEffectReceipt{}, nil, startErr
	}
	if len(start) != 8 ||
		binary.BigEndian.Uint64(start) >= latest.Size ||
		receipt.Input.Proposal.Published.Origin != j.origin {
		return landmarkEffectReceipt{}, nil, ErrCorrupt
	}
	root, err := hashRange(journalNodeReader(tx), 0, latest.Size)
	if err != nil || root != receipt.Input.Proposal.Published.Root {
		return landmarkEffectReceipt{}, nil, errors.Join(err, ErrCorrupt)
	}
	expected, err := j.landmarkClaim(receipt.Claim.Generation,
		receipt.Input)
	if err != nil || expected != receipt.Claim {
		return landmarkEffectReceipt{}, nil, errors.Join(err, ErrCorrupt)
	}
	canonical, err := json.Marshal(receipt)
	if err != nil || !bytes.Equal(canonical, wire) {
		return landmarkEffectReceipt{}, nil, errors.Join(err, ErrCorrupt)
	}
	return receipt, bytes.Clone(wire), nil
}

// AllocateLandmarkFenced allocates one exact published boundary after a
// durable SQL one-shot claim. A pending or uncertain claim never starts a
// second local allocation. maxScanEntries bounds each expiry scan.
func (j *Journal) AllocateLandmarkFenced(now time.Time,
	cadence, maxLifetime time.Duration, maxScanEntries uint64,
	expiry EntryExpiry, effects effect.Claimer,
) (Landmark, bool, error) {
	if j == nil || j.db == nil || !j.FencedCheckpointsReady() ||
		effects == nil || effects.Generation() == 0 ||
		now.IsZero() || now.Unix() <= 0 || cadence < time.Second ||
		maxLifetime < time.Second || maxScanEntries == 0 || expiry == nil {
		return Landmark{}, false, ErrCorrupt
	}
	var previous Landmark
	var receipt landmarkEffectReceipt
	var receiptWire []byte
	if err := j.read(func(tx database.ReadTransaction) error {
		var err error
		previous, err = latestLandmark(tx)
		if err != nil {
			return err
		}
		receipt, receiptWire, err = j.readLandmarkReceipt(tx, previous)
		return err
	}); err != nil {
		return Landmark{}, false, err
	}
	if previous.Number > 0 {
		// Result accepts the current owner generation for a completed
		// historical claim, but compares ID, kind and digest to the row.
		lookup := receipt.Claim
		lookup.Generation = effects.Generation()
		stored, complete, err := effects.Result(lookup)
		if err != nil {
			return Landmark{}, false, err
		}
		if !complete {
			if receipt.Claim.Generation != effects.Generation() {
				return Landmark{}, false, effect.ErrUnresolved
			}
			if err := effects.Complete(receipt.Claim, receiptWire); err != nil {
				return Landmark{}, false, err
			}
			return previous, false, nil
		}
		if !bytes.Equal(stored, receiptWire) {
			return Landmark{}, false, effect.ErrConflict
		}
	}
	input := landmarkEffectInput{
		Origin: j.origin, Cadence: cadence,
		MaxLifetime: maxLifetime, MaxScanEntries: maxScanEntries,
	}
	err := j.read(func(tx database.ReadTransaction) error {
		var err error
		input.Proposal, err = proposeLandmark(tx, now, cadence,
			maxLifetime, maxScanEntries, expiry)
		return err
	})
	if err != nil {
		return Landmark{}, false, err
	}
	if input.Proposal.Previous != previous {
		return Landmark{}, false, ErrConflict
	}
	claim, err := j.landmarkClaim(effects.Generation(), input)
	if err != nil {
		return Landmark{}, false, err
	}
	newReceipt := landmarkEffectReceipt{Version: 2,
		Claim: claim, Input: input}
	wire, err := json.Marshal(newReceipt)
	if err != nil || len(wire) > 4096 {
		return Landmark{}, false, errors.Join(err, ErrLimit)
	}
	if err := effects.Claim(claim); err != nil {
		return Landmark{}, false, err
	}
	err = j.write(func(tx database.WriteTransaction) error {
		if err := requireCheckpointMode(tx, true); err != nil {
			return err
		}
		actual, err := proposeLandmark(tx, now, cadence,
			maxLifetime, maxScanEntries, expiry)
		if err != nil || actual != input.Proposal {
			return errors.Join(err, ErrConflict)
		}
		bucket, err := createJournalTable(tx, landmarkEffectsBucket)
		if err != nil {
			return err
		}
		key := indexKey(actual.Next.Number)
		existingRecord, existingRecordErr := journalRecord(tx, bucket, key[:])
		if existingRecordErr != nil {
			return existingRecordErr
		}
		if existingRecord != nil {
			return ErrConflict
		}
		if err := writeLandmark(tx, actual); err != nil {
			return err
		}
		return tx.Set(bucket, key[:], wire)
	})
	if err != nil {
		return Landmark{}, false, errors.Join(err, effect.ErrUnresolved)
	}
	// Readback proves that the local effect and receipt committed together.
	err = j.read(func(tx database.ReadTransaction) error {
		latest, err := latestLandmark(tx)
		if err != nil || latest != input.Proposal.Next {
			return errors.Join(err, ErrCorrupt)
		}
		_, exact, err := j.readLandmarkReceipt(tx, latest)
		if err != nil || !bytes.Equal(exact, wire) {
			return errors.Join(err, ErrCorrupt)
		}
		return nil
	})
	if err != nil {
		return Landmark{}, false, errors.Join(err, effect.ErrUnresolved)
	}
	if err := effects.Complete(claim, wire); err != nil {
		return Landmark{}, false, err
	}
	return input.Proposal.Next, true, nil
}
