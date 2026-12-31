// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"slices"
	"time"

	"github.com/smallstep/nosql/database"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

// LDPSelection is one durable public envelope, independent of the immutable
// C2SP receipt. Selection time controls cadence only. Freshness always comes
// from each cosignature. The caller authenticates the note on every use.
type LDPSelection struct {
	State            checkpoint.State
	Note             []byte
	Retired          bool // mirror retired offline, preserve positions only until reselection
	SelectedAt       time.Time
	Landmarks        []byte
	Positions        []uint64
	Recent, Extended merkle.Partition
}

var (
	ldpSelectionKey = []byte("LDP-v3")
	ldpReceiptKey   = []byte("LDP-v3-receipt")
	ldpPreviousKey  = []byte("LDP-v3-previous")
)

const (
	maxLDPLandmarkBytes = 16 << 10 // 256 active sizes, the predecessor and the number
	maxLDPValueBytes    = MaxLocalPublicNoteBytes + maxLDPLandmarkBytes + 2*merkle.MaxPartitionHashes*len(merkle.Hash{}) + 256
)

// The checksum detects torn/cross-domain restores. It is not a signature.
func (j *LDPStore) ldpDigest(key, data []byte) []byte {
	h := sha256.New()
	h.Write([]byte("bigfoot-mtc-ldp-v3\x00"))
	h.Write(j.domain[:])
	h.Write([]byte(j.origin))
	h.Write([]byte{0})
	h.Write(key)
	h.Write(data)
	return h.Sum(nil)
}

func (j *LDPStore) encodeSelection(s LDPSelection) ([]byte, error) {
	if s.State.Origin != j.origin || s.State.Validate() != nil || s.State.Size == 0 ||
		s.SelectedAt.UnixNano() <= 0 || s.Retired != (len(s.Note) == 0) || len(s.Note) > MaxLocalPublicNoteBytes ||
		len(s.Landmarks) > maxLDPLandmarkBytes || len(s.Positions) == 0 || len(s.Positions) > 13 ||
		s.Positions[len(s.Positions)-1] != s.State.Size {
		return nil, ErrCorrupt
	}
	_, active, err := ParseActiveLandmarks(s.Landmarks, s.SelectedAt, maxLDPLandmarkBytes, 256)
	if err != nil || len(active) < 2 || active[0].Size > s.State.Size {
		return nil, ErrCorrupt
	}
	wire := binary.BigEndian.AppendUint64([]byte{3}, uint64(s.SelectedAt.UnixNano()))
	wire = append(wire, s.State.Root[:]...)
	wire = append(wire, byte(len(s.Positions)))
	for _, size := range s.Positions {
		wire = binary.BigEndian.AppendUint64(wire, size)
	}
	for _, v := range [][]byte{s.Note, s.Landmarks} {
		wire = binary.BigEndian.AppendUint16(wire, uint16(len(v)))
		wire = append(wire, v...)
	}
	for i, p := range []merkle.Partition{s.Recent, s.Extended} {
		cuts, err := merkle.WindowCuts(s.Positions, 4+8*i)
		if err != nil || !slices.Equal(cuts, p.Cuts) || p.VerifyTarget(s.State.Size, s.State.Root) != nil {
			return nil, ErrCorrupt
		}
		for _, digest := range p.Hashes {
			wire = append(wire, digest[:]...)
		}
	}
	return append(wire, j.ldpDigest(ldpSelectionKey, wire)...), nil
}

func (j *LDPStore) decodeSelection(wire []byte) (LDPSelection, error) {
	var empty LDPSelection
	if len(wire) < 1+8+len(merkle.Hash{})+1+sha256.Size || len(wire) > maxLDPValueBytes || wire[0] != 3 {
		return empty, ErrCorrupt
	}
	body := wire[:len(wire)-sha256.Size]
	if !bytes.Equal(wire[len(body):], j.ldpDigest(ldpSelectionKey, body)) {
		return empty, ErrCorrupt
	}
	s := LDPSelection{SelectedAt: time.Unix(0, int64(binary.BigEndian.Uint64(body[1:9]))).UTC()}
	s.State.Origin = j.origin
	copy(s.State.Root[:], body[9:])
	b := body[9+len(s.State.Root):]
	count := int(b[0])
	b = b[1:]
	if count == 0 || count > 13 || len(b) < count*8 {
		return empty, ErrCorrupt
	}
	for range count {
		s.Positions = append(s.Positions, binary.BigEndian.Uint64(b))
		b = b[8:]
	}
	s.State.Size = s.Positions[count-1]
	for _, dst := range []*[]byte{&s.Note, &s.Landmarks} {
		if len(b) < 2 {
			return empty, ErrCorrupt
		}
		n := int(binary.BigEndian.Uint16(b))
		if len(b) < 2+n {
			return empty, ErrCorrupt
		}
		*dst = bytes.Clone(b[2 : 2+n])
		b = b[2+n:]
	}
	s.Retired = len(s.Note) == 0
	for i, p := range []*merkle.Partition{&s.Recent, &s.Extended} {
		cuts, err := merkle.WindowCuts(s.Positions, 4+8*i)
		if err != nil {
			return empty, ErrCorrupt
		}
		count, err := merkle.PartitionHashCount(cuts)
		if err != nil || count > merkle.MaxPartitionHashes || len(b) < count*len(merkle.Hash{}) {
			return empty, ErrCorrupt
		}
		p.Version, p.Cuts, p.Hashes = 1, cuts, make([]merkle.Hash, count)
		for k := range p.Hashes {
			copy(p.Hashes[k][:], b)
			b = b[len(merkle.Hash{}):]
		}
	}
	if len(b) != 0 {
		return empty, ErrCorrupt
	}
	if _, err := j.encodeSelection(s); err != nil {
		return empty, err
	}
	return s, nil
}

func (j *LDPStore) checkLDPScope() error {
	if j == nil || j.db == nil {
		return ErrCorrupt
	}
	var owner database.DB = j.db
	if j.authority != nil && j.authority.family != nil {
		owner = j.authority.family.store
	}
	scope := database.ScopeOf(owner)
	if j.fenced && scope != database.SharedTransactions || !j.fenced && scope != database.ExclusiveFileTransactions {
		return database.ErrOpNotSupported
	}
	return nil
}

// LDPSelection returns the current envelope and opaque CAS token. No token
// means this journal has yet to expose a v3 size. A later published head
// still covers the selected prefix; it does not change the target.
func (j *LDPStore) LDPSelection(ctx context.Context) (LDPSelection, []byte, error) {
	return j.readSelection(ctx, false)
}

// PromotionBase may reconstruct the selection from the exact receipt of its
// last conditional publication. No GET repairs or serves an unverified copy.
// Two different valid versions require rereading, never a preferred winner.
func (j *LDPStore) PromotionBase(ctx context.Context) (LDPSelection, []byte, error) {
	return j.readSelection(ctx, true)
}

func (j *LDPStore) readSelection(ctx context.Context, producer bool) (LDPSelection, []byte, error) {
	var empty LDPSelection
	if ctx == nil {
		return empty, nil, ErrConflict
	}
	if err := j.checkLDPScope(); err != nil {
		return empty, nil, err
	}
	if err := ctx.Err(); err != nil {
		return empty, nil, err
	}
	wire, ok, err := j.readValue(ldpReceiptKey, maxLDPValueBytes)
	if err != nil {
		return empty, nil, err
	}
	visible, found, err := j.readValue(ldpSelectionKey, maxLDPValueBytes)
	if err != nil || !found && !ok {
		return empty, nil, err
	}
	if !ok {
		return empty, nil, errors.Join(ErrCorrupt, errLDPReceipt)
	}
	s, err := j.decodeSelection(wire)
	if err != nil {
		return empty, nil, errors.Join(err, errLDPReceipt)
	}
	if !bytes.Equal(wire, visible) {
		if !producer {
			return empty, nil, ErrConflict
		}
		if _, err := j.decodeSelection(visible); err == nil {
			return empty, nil, ErrConflict
		}
		// Skip the cadence shortcut. Rebuild with the authenticated
		// promotion and the last confirmed positions.
		s.Retired = true
	}
	published, err := j.Published()
	if err != nil || published.Size < s.State.Size || published.Origin != s.State.Origin ||
		published.Size == s.State.Size && published.Root != s.State.Root {
		return empty, nil, errors.Join(ErrConflict, err)
	}
	root, err := j.RootAt(s.State.Size)
	if err != nil || root != s.State.Root {
		return empty, nil, errors.Join(ErrCorrupt, err)
	}
	return s, wire, ctx.Err()
}

// LDPPartition reads only complete nodes in the common partition. Reads are
// cancellable and limited independently of the number of individual proofs.
func (j *LDPStore) LDPPartition(ctx context.Context, cuts []uint64, target checkpoint.State) (merkle.Partition, error) {
	if ctx == nil {
		return merkle.Partition{}, ErrConflict
	}
	if err := j.checkLDPScope(); err != nil {
		return merkle.Partition{}, err
	}
	store, ok := j.db.(database.ContextBoundedReader)
	if !ok || target.Origin != j.origin || target.Size == 0 || target.Validate() != nil {
		return merkle.Partition{}, ErrCorrupt
	}
	remaining := merkle.MaxPartitionHashes
	read := func(level uint8, index uint64) (merkle.Hash, error) {
		if remaining == 0 {
			return merkle.Hash{}, ErrLimit
		}
		remaining--
		key := nodeKey(level, index)
		var hash merkle.Hash
		table, node := nodesBucket, key[:]
		if j.authority != nil {
			table, node = noSQLJournalTable, noSQLKey('n', key[:])
		}
		wire, err := store.GetBoundedContext(ctx, table, node, len(hash))
		if err != nil || len(wire) != len(hash) {
			return hash, errors.Join(ErrCorrupt, err)
		}
		copy(hash[:], wire)
		return hash, nil
	}
	p, err := merkle.BuildPartition(cuts, func(start, end uint64) (merkle.Hash, error) {
		if end > target.Size {
			return merkle.Hash{}, ErrCorrupt
		}
		return hashRange(read, start, end)
	})
	if err != nil || p.VerifyTarget(target.Size, target.Root) != nil {
		return merkle.Partition{}, errors.Join(ErrCorrupt, err)
	}
	return p, ctx.Err()
}
