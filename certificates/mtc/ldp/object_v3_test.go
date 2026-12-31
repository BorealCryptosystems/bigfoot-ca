// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ldp

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

func objectVector(t testing.TB, name string) []byte {
	t.Helper()
	wire, err := os.ReadFile(filepath.Join("..", "..", "..", "docs", "mtc-continuity", "vectors", name+".bin"))
	if err != nil {
		t.Fatal(err)
	}
	return wire
}
func vectorRequest(kind string) ObjectRequest {
	r := ObjectRequest{Kind: kind, Block: 1024}
	for i := range r.Snapshot {
		r.Snapshot[i] = 1
	}
	if kind == "window" {
		r.Block = 0
	}
	return r
}
func vectorRoot(t *testing.T, raw string) merkle.Hash {
	t.Helper()
	b, err := hex.DecodeString(raw)
	if err != nil || len(b) != 32 {
		t.Fatal("root vector")
	}
	return merkle.Hash(b)
}

func TestObjectV3IndependentWire(t *testing.T) {
	const n = 5500000
	target := vectorRoot(t, "2df240105f91bbe86f66efc6542fac4bc7c2ddfa96c82c6b8e56b8336a2b5e0b")
	old := map[string]merkle.Hash{
		"compact":   vectorRoot(t, "08235a5b7107dd89b7849e67e78a196228b61824181ee679ea7d8be1d25c8cf4"),
		"universal": vectorRoot(t, "69ae9c29ea297076cdb07ecd6f4c7c9d388e1822e78b257bc4e55c9d3a05ddaf"),
	}
	d := decoder{data: objectVector(t, "short")}
	short, err := decodePartition(&d, 6)
	if err != nil || len(short.Cuts) != 6 || short.VerifyTarget(n, target) != nil {
		t.Fatal("short partition", err)
	}
	again, err := appendPartition(nil, short, 6)
	if err != nil || !bytes.Equal(d.data, again) {
		t.Fatal("short wire", err)
	}
	for _, tc := range []struct {
		file, kind string
		status     uint8
		size       int
		invalid    bool
	}{
		{"window", "window", 0, 2537, false},
		{"descriptor", "descriptor", 1, 112, false},
		{"compact", "compact", 1, 2831, false},
		{"universal", "universal", 1, 20327, false},
		{"unavailable", "descriptor", 0, 112, false},
		{"fallback", "universal", 0, 20327, false},
		{"compact-bad", "compact", 1, 2831, true},
		{"universal-bad", "universal", 1, 20327, true},
	} {
		t.Run(tc.file, func(t *testing.T) {
			req := vectorRequest(tc.kind)
			data := objectVector(t, tc.file)
			detached := bytes.Clone(data)
			obj, err := ParseObjectV3(req, detached)
			clear(detached)
			if err != nil || obj.Status != tc.status || len(data) != tc.size {
				t.Fatal("independent bytes", err)
			}
			p := obj.Partition
			encoded, err := MarshalObjectV3(req, obj.Mask, obj.Status, p)
			if err != nil || !bytes.Equal(encoded, data) {
				t.Fatal("object round trip", err)
			}
			switch tc.kind {
			case "descriptor":
				if p.Version != 0 || p.Hashes != nil || p.Cuts != nil {
					t.Fatal("descriptor partition")
				}
			case "window":
				cuts, err := merkle.WindowCuts(p.Cuts[1:], 4)
				if err != nil || !slices.Equal(cuts, short.Cuts) || p.VerifyTarget(n, target) != nil {
					t.Fatal("window", err)
				}
			default:
				compact := tc.kind == "compact"
				cuts, err := merkle.ArchiveCuts(req.Block, n, 0, obj.Mask, compact)
				if err != nil || !slices.Equal(cuts, p.Cuts) {
					t.Fatal("archive geometry", err)
				}
				h := uint64(524401)
				if compact {
					h--
				}
				err = p.Verify(h, old[tc.kind], n, target)
				if tc.invalid && !errors.Is(err, merkle.ErrProof) || !tc.invalid && err != nil {
					t.Fatal("target", err)
				}
			}
		})
	}
}

func TestObjectV3EncodingBounds(t *testing.T) {
	req := vectorRequest("compact")
	good := objectVector(t, "compact")
	obj, err := ParseObjectV3(req, good)
	if err != nil {
		t.Fatal(err)
	}
	reject := func(reason string, b []byte) {
		t.Helper()
		if _, err := ParseObjectV3(req, b); err == nil {
			t.Fatal(reason)
		}
	}
	for end := range good {
		reject("truncated", good[:end])
	}
	for _, i := range []int{0, 7, 8, 39, 40, 41, 46, 47, 112, 113, 114, 115, 120} {
		b := bytes.Clone(good)
		b[i] ^= 1
		reject("object header, version, cut count or first cut", b)
	}
	reject("trailing byte", append(bytes.Clone(good), 0))
	reject("oversize", make([]byte, MaxObjectBytesV3+1))
	b := bytes.Clone(good)
	copy(b[121:127], b[127:133])
	reject("duplicate cut", b)
	b = bytes.Clone(good)
	countAt := 115 + 6*len(obj.Partition.Cuts)
	binary.BigEndian.PutUint16(b[countAt:], uint16(len(obj.Partition.Hashes)-1))
	reject("declared one fewer hash with matching payload", b[:len(b)-32])
	binary.BigEndian.PutUint16(b[countAt:], uint16(len(obj.Partition.Hashes)+1))
	reject("declared trailing hash with matching payload", append(b, make([]byte, 32)...))
	p := obj.Partition
	p.Hashes = p.Hashes[1:]
	if _, err := MarshalObjectV3(req, obj.Mask, 1, p); err == nil {
		t.Fatal("truncated hash vector")
	}
	p = obj.Partition
	p.Cuts = []uint64{0, merkle.MaxTreeSize + 1}
	if _, err := MarshalObjectV3(req, obj.Mask, 1, p); err == nil {
		t.Fatal("uint48 overflow")
	}
	if _, err := MarshalObjectV3(req, [64]byte{}, 0, obj.Partition); err == nil {
		t.Fatal("compact without index")
	}
	if _, err := MarshalObjectV3(vectorRequest("window"), [64]byte{}, 0, obj.Partition); err == nil {
		t.Fatal("too many window cuts")
	}
	if _, err := MarshalObjectV3(vectorRequest("window"), obj.Mask, 1, obj.Partition); err == nil {
		t.Fatal("window with index")
	}
	d := vectorRequest("descriptor")
	if _, err := MarshalObjectV3(d, obj.Mask, 1, obj.Partition); err == nil {
		t.Fatal("descriptor with partition")
	}
	for _, bad := range [][]byte{objectVector(t, "descriptor")[:111], append(objectVector(t, "descriptor"), 0), good} {
		if _, err := ParseObjectV3(d, bad); err == nil {
			t.Fatal("descriptor size")
		}
	}
	if _, err := MarshalObjectV3(d, obj.Mask, 0, merkle.Partition{}); err == nil {
		t.Fatal("unavailable nonzero")
	}
	if _, err := MarshalObjectV3(d, obj.Mask, 3, merkle.Partition{}); err == nil {
		t.Fatal("unknown index status")
	}
	part, err := MarshalObjectV3(d, obj.Mask, 2, merkle.Partition{})
	parsed, perr := ParseObjectV3(d, part)
	if err != nil || perr != nil || parsed.Status != 2 || parsed.Mask != obj.Mask {
		t.Fatal("partial", err, perr)
	}
	for _, block := range []uint64{0, merkle.MaxTreeSize / 512} {
		d.Block = block
		var mask [64]byte
		if block == 0 {
			mask[0] = 1
		} else {
			mask[63] = 128
		}
		if _, err := MarshalObjectV3(d, mask, 1, merkle.Partition{}); err == nil {
			t.Fatal("impossible start", block)
		}
	}
}

func TestObjectV3PathsAndRequests(t *testing.T) {
	var snapshot [32]byte
	snapshot[0] = 0xab
	const last = merkle.MaxTreeSize / 512
	for _, kind := range []string{"window", "compact", "universal", "descriptor"} {
		for _, block := range []uint64{0, last} {
			req := ObjectRequest{Snapshot: snapshot, Kind: kind, Block: block}
			if kind == "window" && block > 0 {
				if req.code() != 0 {
					t.Fatal("window with block")
				}
				continue
			}
			again, err := ParseObjectPath(req.path())
			if err != nil || req != again || len(req.path()) > MaxObjectPathBytesV3 {
				t.Fatal(req, err)
			}
		}
	}
	prefix := "continuity/v3/" + hex.EncodeToString(snapshot[:]) + "/"
	for _, bad := range []string{
		"", strings.Repeat("a", MaxObjectPathBytesV3+1), "/" + prefix + "window", strings.ToUpper(prefix) + "window",
		"continuity/v3/" + strings.Repeat("0", 64) + "/window", "continuity/v3/" + strings.Repeat("x", 64) + "/window",
		prefix + "0/window", prefix + "descriptor", prefix + "window/", prefix + "window?x", prefix + "0/other",
		prefix + "-1/compact", prefix + "+1/compact", prefix + "01/compact", prefix + "549755813888/universal",
	} {
		if _, err := ParseObjectPath(bad); err == nil {
			t.Fatal("bad path", bad)
		}
	}
	if (ObjectRequest{Snapshot: snapshot, Kind: "universal", Block: last + 1}).code() != 0 {
		t.Fatal("block overflow")
	}
	raw := "v=3&st=281474976710654&ed=281474976710655"
	q, err := ParseRequestV3(raw)
	if err != nil || len(raw) != MaxQueryBytesV3 {
		t.Fatal("uint48", err)
	}
	if _, err := ParseRequestV3(raw + "0"); !errors.Is(err, ErrLimit) {
		t.Fatal("query limit")
	}
	for _, base := range []string{"https://log.test/missing", "https://log.test/ldp/", "https://log.test/%6cdp", "http://log.test/ldp"} {
		if _, err := RequestURLV3(base, 256, q); err == nil {
			t.Fatal("noncanonical base", base)
		}
	}
}

func TestObjectV3SnapshotBinding(t *testing.T) {
	raw := objectVector(t, "short")
	p, err := decodePartition(&decoder{data: raw}, 6)
	if err != nil {
		t.Fatal(err)
	}
	root := vectorRoot(t, "2df240105f91bbe86f66efc6542fac4bc7c2ddfa96c82c6b8e56b8336a2b5e0b")
	r := ResponseV3{Landmarks: []byte("obs"), Window: p, Checkpoint: Checkpoint{Size: 5500000, Root: root, Signatures: []TimedCosignature{{ID: []byte{1}, Timestamp: 2, Signature: []byte{3}}}}}
	// Manually encode one envelope without using the Go encoders.
	pre := []byte("LDPA0003\x00\x03log\x00\x00\x03obs\x00\x00\x36\x00\x00\x00\x53\xec\x60")
	pre = append(pre, root[:]...)
	pre = append(pre, 0, 0, 13, 0, 0, 0, 0, 0, 0, 0, 2, 1, 1, 0, 1, 3)
	want := sha256.Sum256(append(pre, raw...))
	if got := SnapshotID("log", r); got != want || SnapshotID("other", r) == want {
		t.Fatal("snapshot preimage", got, want)
	}
	if SnapshotID("", r) != ([32]byte{}) || SnapshotID(strings.Repeat("x", 65536), r) != ([32]byte{}) {
		t.Fatal("bad origin")
	}
	r.Window.Version = 2
	if SnapshotID("log", r) != ([32]byte{}) {
		t.Fatal("invalid partition")
	}
	r.Window.Version = 1
	r.Checkpoint.Signatures = nil
	if SnapshotID("log", r) != ([32]byte{}) {
		t.Fatal("invalid checkpoint")
	}
}

func FuzzObjectV3(f *testing.F) {
	for _, kind := range []string{"compact", "universal", "window", "descriptor"} {
		f.Add(vectorRequest(kind).path(), objectVector(f, kind))
	}
	f.Fuzz(func(t *testing.T, path string, b []byte) {
		req, err := ParseObjectPath(path)
		if err != nil {
			return
		}
		if path != req.path() {
			t.Fatal("noncanonical path")
		}
		obj, err := ParseObjectV3(req, b)
		if err != nil {
			return
		}
		encoded, err := MarshalObjectV3(req, obj.Mask, obj.Status, obj.Partition)
		if err != nil || !bytes.Equal(b, encoded) {
			t.Fatal("ambiguous object")
		}
	})
}

func TestObjectV3PartialIndex(t *testing.T) {
	dReq := vectorRequest("descriptor")
	cReq := vectorRequest("compact")
	desc, err := ParseObjectV3(dReq, objectVector(t, "partial-descriptor"))
	if err != nil || desc.Status != 2 || desc.Mask[2]&2 != 0 {
		t.Fatal("known gap", err)
	}
	if compact, err := merkle.UseCompact(524305, 5500000, 0, desc.Mask); err != nil || compact {
		t.Fatal("omitted size chose compact")
	}
	full, err := ParseObjectV3(cReq, objectVector(t, "partial"))
	if err != nil || desc.Status != full.Status || desc.Mask != full.Mask {
		t.Fatal("partial controls", err)
	}
	old := vectorRoot(t, "08235a5b7107dd89b7849e67e78a196228b61824181ee679ea7d8be1d25c8cf4")
	target := vectorRoot(t, "2df240105f91bbe86f66efc6542fac4bc7c2ddfa96c82c6b8e56b8336a2b5e0b")
	if err := full.Partition.VerifyArchive(524400, old, 5500000, target, 0, desc.Mask, true); err != nil {
		t.Fatal(err)
	}
	different, err := ParseObjectV3(cReq, objectVector(t, "partial-different"))
	if err != nil || desc.Mask == different.Mask || different.Partition.VerifyTarget(5500000, target) != nil ||
		different.Partition.VerifyArchive(524400, old, 5500000, target, 0, desc.Mask, true) != merkle.ErrProof {
		t.Fatal("mask mismatch", err)
	}
	if _, err := ParseObjectV3(dReq, objectVector(t, "mask-short")); err == nil {
		t.Fatal("short mask")
	}
	if _, err := ParseObjectV3(cReq, objectVector(t, "status-bad")); err == nil {
		t.Fatal("unknown status")
	}
}

// The general-purpose partition budget may admit more hash bytes than
// fit an object. Enforce the complete object ceiling on serialization.
func TestObjectV3GeometryBudget(t *testing.T) {
	p := merkle.Partition{Version: 1, Cuts: []uint64{0}}
	for i := uint64(1); i <= 26; i++ {
		p.Cuts = append(p.Cuts, i<<41-1)
	}
	count, err := merkle.PartitionHashCount(p.Cuts)
	if err != nil || count < 1024 {
		t.Fatal("budget setup", err, count)
	}
	p.Hashes = make([]merkle.Hash, count)
	if _, err := MarshalObjectV3(vectorRequest("universal"), [64]byte{}, 0, p); !errors.Is(err, ErrLimit) {
		t.Fatal("oversize encoded object", err)
	}
	// Cut at odd positions, maximizing split depths, and carry to uint48.
	p.Cuts = []uint64{0}
	for i := uint64(1); i <= 12; i++ {
		p.Cuts = append(p.Cuts, (i<<44)-1)
	}
	p.Cuts = append(p.Cuts, merkle.MaxTreeSize)
	count, err = merkle.PartitionHashCount(p.Cuts)
	if err != nil || count > 48+12*47 {
		t.Fatal("long window budget", count, err)
	}
	p.Hashes = make([]merkle.Hash, count)
	wire, err := MarshalObjectV3(vectorRequest("window"), [64]byte{}, 0, p)
	if err != nil || len(wire) > 19785 {
		t.Fatal("window wire", len(wire), err)
	}
}
