// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package effect

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"time"

	"github.com/smallstep/nosql/database"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
)

const PublicCAPromotionKind byte = 6
const PublicMirrorPromotionKind byte = 7
const MaxPublicNoteBytes = 16 << 10
const MaxPublicSnapshotBytes = 32 << 10

var publicSnapshotBucket = []byte("public-snapshot-v2")
var publicSnapshotKey = []byte("current")

// PublicCheckpointProof is the exact SQL-confirmed candidate and signature
// identity that must be compared with the independently verified local view.
type PublicCheckpointProof struct {
	Version               int
	CandidateID           [32]byte
	Candidate             checkpoint.Candidate
	CASignatureDigest     [32]byte
	MirrorSignatureDigest [32]byte
	EffectIDs             [6][32]byte
}

func (p PublicCheckpointProof) Valid() bool {
	id, err := p.Candidate.ID()
	if err != nil || p.Version != 3 || p.CandidateID != id ||
		p.CASignatureDigest == [32]byte{} ||
		p.MirrorSignatureDigest == [32]byte{} {
		return false
	}
	seen := make(map[[32]byte]struct{}, len(p.EffectIDs))
	for _, effectID := range p.EffectIDs {
		if effectID == [32]byte{} {
			return false
		}
		if _, duplicate := seen[effectID]; duplicate {
			return false
		}
		seen[effectID] = struct{}{}
	}
	return true
}

type publicPromotionInput struct {
	Proof      PublicCheckpointProof
	NoteDigest [32]byte
}

// PublicPromotionClaim binds one authority, checkpoint, distribution role and
// exact note to a unique one-shot SQL claim. Generation is checked by SQL.
func PublicPromotionClaim(generation uint64, kind byte,
	proof PublicCheckpointProof, note []byte,
) (Claim, error) {
	if generation == 0 || kind != PublicCAPromotionKind &&
		kind != PublicMirrorPromotionKind || !proof.Valid() ||
		len(note) == 0 || len(note) > MaxPublicNoteBytes {
		return Claim{}, ErrInvalid
	}
	digest, err := PayloadDigest(kind, publicPromotionInput{
		Proof:      proof,
		NoteDigest: sha256.Sum256(note),
	})
	if err != nil {
		return Claim{}, err
	}
	h := sha256.New()
	_, _ = h.Write([]byte("bigfoot-ca/mtc-public-promotion-id/v2\x00"))
	_, _ = h.Write([]byte{byte(len(proof.Candidate.Origin))})
	_, _ = h.Write([]byte(proof.Candidate.Origin))
	var size [8]byte
	binary.BigEndian.PutUint64(size[:], proof.Candidate.Size)
	_, _ = h.Write(size[:])
	_, _ = h.Write(proof.Candidate.Root[:])
	_, _ = h.Write([]byte{kind})
	_, _ = h.Write(digest[:])
	var id [32]byte
	copy(id[:], h.Sum(nil))
	return Claim{
		Generation: generation,
		ID:         id,
		Digest:     digest,
		Kind:       kind,
	}, nil
}

// PublicSnapshot is the durable local publication record. The timestamp is
// preserved across restarts and never reset by a read or reconstruction.
type PublicSnapshot struct {
	Version    int
	Claim      Claim
	Proof      PublicCheckpointProof
	Note       []byte
	PromotedAt time.Time
}

func (s PublicSnapshot) Marshal() ([]byte, error) {
	if s.Version != 2 || !s.Claim.Valid() || s.PromotedAt.IsZero() ||
		s.PromotedAt.Location() != time.UTC {
		return nil, ErrInvalid
	}
	expected, err := PublicPromotionClaim(s.Claim.Generation, s.Claim.Kind,
		s.Proof, s.Note)
	if err != nil || expected != s.Claim {
		return nil, ErrInvalid
	}
	wire, err := json.Marshal(s)
	if err != nil || len(wire) > MaxPublicSnapshotBytes {
		return nil, ErrInvalid
	}
	return wire, nil
}

func ParsePublicSnapshot(wire []byte) (PublicSnapshot, error) {
	if len(wire) == 0 || len(wire) > MaxPublicSnapshotBytes {
		return PublicSnapshot{}, ErrCorrupt
	}
	var snapshot PublicSnapshot
	if json.Unmarshal(wire, &snapshot) != nil {
		return PublicSnapshot{}, ErrCorrupt
	}
	canonical, err := snapshot.Marshal()
	if err != nil || !bytes.Equal(wire, canonical) {
		return PublicSnapshot{}, ErrCorrupt
	}
	return snapshot, nil
}

type publicPromotionResult struct {
	Version        int
	Claim          Claim
	SnapshotDigest [32]byte
}

// PublicSnapshotResult is the bounded exact result stored in both the local
// effect ledger and the CA's SQL effect registry.
func PublicSnapshotResult(wire []byte) ([]byte, error) {
	snapshot, err := ParsePublicSnapshot(wire)
	if err != nil {
		return nil, err
	}
	return json.Marshal(publicPromotionResult{
		Version:        2,
		Claim:          snapshot.Claim,
		SnapshotDigest: sha256.Sum256(wire),
	})
}

// ReadPublicSnapshotTransaction requires a completed local effect receipt for the exact
// persisted snapshot. It does not infer success from a pending intent.
func ReadPublicSnapshotTransaction(tx database.ReadTransaction) (PublicSnapshot, bool, error) {
	return readPublicSnapshotTransaction(tx, 0)
}

func readPublicSnapshotTransaction(tx database.ReadTransaction, number uint16) (PublicSnapshot, bool, error) {
	present, err := tx.TableExists(publicSnapshotBucket)
	if err != nil {
		return PublicSnapshot{}, false, err
	}
	if !present {
		return PublicSnapshot{}, false, nil
	}
	wire, err := effectRecord(tx, publicSnapshotBucket, snapshotKey(number))
	if err != nil {
		return PublicSnapshot{}, false, err
	}
	if wire == nil {
		return PublicSnapshot{}, false, nil
	}
	snapshot, err := ParsePublicSnapshot(wire)
	if err != nil {
		return PublicSnapshot{}, false, err
	}
	result, found, err := lookupTransaction(tx, snapshot.Claim.ID, receiptKey(number, snapshot.Claim.ID))
	if err != nil || !found || !result.Complete ||
		result.Claim != snapshot.Claim {
		return PublicSnapshot{}, false, ErrCorrupt
	}
	expected, err := PublicSnapshotResult(wire)
	if err != nil || !bytes.Equal(result.Bytes, expected) {
		return PublicSnapshot{}, false, ErrCorrupt
	}
	return snapshot, true, nil
}

// WritePublicSnapshotTransaction atomically persists the local one-shot effect receipt
// and the exact snapshot. A conflicting or unresolved prior effect blocks the
// write; no expiry or timeout grants another promotion.
func WritePublicSnapshotTransaction(tx database.WriteTransaction,
	snapshot PublicSnapshot,
) ([]byte, error) {
	return writePublicSnapshotTransaction(tx, snapshot, 0)
}

func writePublicSnapshotTransaction(tx database.WriteTransaction, snapshot PublicSnapshot, number uint16) ([]byte, error) {
	wire, err := snapshot.Marshal()
	if err != nil {
		return nil, err
	}
	if err := InitTransaction(tx); err != nil {
		return nil, err
	}
	if err := tx.CreateTable(publicSnapshotBucket); err != nil {
		return nil, err
	}
	prior, found, err := readPublicSnapshotTransaction(tx, number)
	if err != nil {
		return nil, err
	}
	if found && (snapshot.Proof.Candidate.Size < prior.Proof.Candidate.Size ||
		snapshot.Proof.Candidate.Size == prior.Proof.Candidate.Size &&
			(snapshot.Proof.Candidate.Root != prior.Proof.Candidate.Root ||
				!bytes.Equal(snapshot.Note, prior.Note))) {
		return nil, ErrConflict
	}
	result, first, err := beginTransaction(tx, snapshot.Claim, receiptKey(number, snapshot.Claim.ID))
	if err != nil {
		return nil, err
	}
	if !first {
		if !result.Complete || !found || prior.Claim != snapshot.Claim ||
			!bytes.Equal(prior.Note, snapshot.Note) {
			return nil, ErrUnresolved
		}
		return bytes.Clone(result.Bytes), nil
	}
	response, err := PublicSnapshotResult(wire)
	if err != nil {
		return nil, err
	}
	if err := tx.Set(publicSnapshotBucket, snapshotKey(number), wire); err != nil {
		return nil, err
	}
	if err := completeTransaction(tx, snapshot.Claim, response, receiptKey(number, snapshot.Claim.ID)); err != nil {
		return nil, err
	}
	return response, nil
}
