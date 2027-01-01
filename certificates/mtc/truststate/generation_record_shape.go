// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"math"

	"github.com/smallstep/nosql/database"
)

// decodeGenerationSecurityShape inspects old and new policy budgets alike.
// Both inspection and policy-constrained decoding use the same grammar.
func decodeGenerationSecurityShape(data []byte) (generationSecurity, error) {
	return parseSecurity(data, nil)
}

func decodeGenerationSecurity(data []byte, limits generationRecordLimits) (generationSecurity, error) {
	if _, err := limits.baseBytes(); err != nil {
		return generationSecurity{}, err
	}
	return parseSecurity(data, &limits)
}

func parseSecurity(data []byte, policy *generationRecordLimits) (generationSecurity, error) {
	if len(data) == 0 || data[0] != generationSecurityFormat {
		return generationSecurity{}, ErrGenerationFormat
	}
	if len(data) < generationRecordFixedBytes || len(data) > database.MaxBoundedGetValueBytes {
		return generationSecurity{}, ErrState
	}
	var record generationSecurity
	copy(record.Identity[:], data[1:33])
	record.Version = binary.BigEndian.Uint64(data[33:41])
	copy(record.Digest[:], data[41:73])
	record.Revocation = generationRevocation(data[73])
	switch data[74] {
	case 0:
		if !bytes.Equal(data[75:115], make([]byte, 40)) {
			return generationSecurity{}, ErrState
		}
	case 1:
		record.CRL = &generationCRL{Number: binary.BigEndian.Uint64(data[75:83])}
		copy(record.CRL.DERHash[:], data[83:115])
	default:
		return generationSecurity{}, ErrState
	}
	record.Assurance.Mode = generationValidation(data[115])
	copy(record.Assurance.SPKI[:], data[116:148])
	heads := int(binary.BigEndian.Uint16(data[148:150]))
	if policy != nil && heads > policy.MaxHeads || heads > (len(data)-generationRecordFixedBytes)/journalBytes {
		return generationSecurity{}, ErrState
	}
	// First pass checks every tag, length and exact consumption before
	// allocating any list. Only the second pass materializes witnesses.
	scan := securityReader{data: data[150:]}
	for range heads {
		if !scan.journal(nil) {
			return generationSecurity{}, ErrState
		}
	}
	if len(scan.data) < 4 {
		return generationSecurity{}, ErrState
	}
	ranges := uint64(binary.BigEndian.Uint32(scan.data))
	available := len(scan.data) - 4
	if ranges*generationRangeBytes != uint64(available) || policy != nil && ranges > uint64(policy.MaxRanges) {
		return generationSecurity{}, ErrState
	}
	limits := generationRecordLimits{MaxHeads: max(1, heads), MaxRanges: int(ranges)}
	if policy != nil {
		limits = *policy
	}
	record.Heads = make([]generationHead, heads)
	reader := securityReader{data: data[150:]}
	for i := range record.Heads {
		if !reader.journal(&record.Heads[i]) {
			return generationSecurity{}, ErrState
		}
	}
	if len(reader.data) != len(scan.data) {
		return generationSecurity{}, ErrState
	}
	record.Ranges = make([]generationRange, int(ranges))
	for i := range record.Ranges {
		offset := 4 + i*generationRangeBytes
		record.Ranges[i].Start = binary.BigEndian.Uint64(scan.data[offset:])
		copy(record.Ranges[i].End[:], scan.data[offset+8:offset+generationRangeBytes])
	}
	if err := record.validate(limits); err != nil {
		return generationSecurity{}, err
	}
	return record, nil
}

type securityReader struct{ data []byte }

func (r *securityReader) take(n int) []byte {
	if len(r.data) < n {
		return nil
	}
	part := r.data[:n]
	r.data = r.data[n:]
	return part
}

func readPosition(log uint16, data []byte) GenerationHead {
	h := GenerationHead{Log: log, Size: binary.BigEndian.Uint64(data)}
	copy(h.Root[:], data[8:positionBytes])
	return h
}

func (r *securityReader) journal(h *generationHead) bool {
	base := r.take(generationHeadBytes + 1)
	if base == nil || base[generationHeadBytes] > 1 {
		return false
	}
	log := binary.BigEndian.Uint16(base)
	if h != nil {
		pos := readPosition(log, base[2:])
		h.Log, h.Size, h.Root = log, pos.Size, pos.Root
	}
	if base[generationHeadBytes] == 1 {
		id := r.take(statementBytes)
		if id == nil || [32]byte(id) == ([32]byte{}) {
			return false
		}
		if h != nil {
			h.Attestation = [32]byte(id)
		}
	}
	flags := r.take(2)
	if flags == nil || flags[0] > 1 || flags[1] > 1 {
		return false
	}
	if h != nil {
		h.Incomplete = flags[0] == 1
	}
	if flags[1] == 1 {
		p := r.take(positionBytes)
		if p == nil {
			return false
		}
		if h != nil {
			h.PMax = readPosition(log, p)
		}
	}
	pairs, ok := r.pairs(h != nil, false)
	if !ok {
		return false
	}
	if len(pairs) > 0 {
		h.Conflict = pairs[0]
		if len(pairs) > 1 {
			h.Additional = pairs[1:]
		}
	}
	count := r.take(2)
	if count == nil {
		return false
	}
	n := int(binary.BigEndian.Uint16(count))
	if n > len(r.data)/(resolutionBytes+conflictBytes) {
		return false
	}
	if h != nil && n != 0 {
		h.Resolved = make([]resolvedConflict, n)
	}
	for i := range n {
		base := r.take(positionBytes + 32 + 1)
		if base == nil || base[positionBytes+32] > 1 {
			return false
		}
		var resolution resolvedConflict
		if h != nil {
			resolution.Resume = readPosition(log, base)
			copy(resolution.Decision[:], base[positionBytes:])
		}
		if base[positionBytes+32] == 1 {
			scope := r.take(scopeBytes)
			if scope == nil {
				return false
			}
			cutoff := binary.BigEndian.Uint64(scope[41:49])
			if cutoff == 0 || cutoff > math.MaxInt64 {
				return false
			}
			if h != nil {
				resolution.Scope.Rejected = readPosition(log, scope)
				resolution.Scope.Relations = scope[40]
				resolution.Scope.Cutoff = int64(cutoff)
				copy(resolution.Scope.Key[:], scope[49:])
			}
		}
		pairs, ok := r.pairs(h != nil, true)
		if !ok {
			return false
		}
		if h != nil {
			resolution.Pairs = pairs
			h.Resolved[i] = resolution
		}
	}
	return true
}

func (r *securityReader) pairs(decode, required bool) ([]HeadConflict, bool) {
	count := r.take(2)
	if count == nil {
		return nil, false
	}
	n := int(binary.BigEndian.Uint16(count))
	if required && n == 0 || n > len(r.data)/conflictBytes {
		return nil, false
	}
	var pairs []HeadConflict
	if decode && n > 0 {
		pairs = make([]HeadConflict, n)
	}
	for i := range n {
		base := r.take(conflictBytes)
		if base == nil || binary.BigEndian.Uint64(base) == 0 {
			return nil, false
		}
		nodes := int(base[conflictBytes-1])
		if nodes > maxGenerationProofHashes {
			return nil, false
		}
		witness := r.take(nodes * 32)
		if len(witness) != nodes*32 {
			return nil, false
		}
		if decode {
			c := &pairs[i]
			c.Size = binary.BigEndian.Uint64(base)
			copy(c.First[:], base[8:40])
			c.SecondSize = binary.BigEndian.Uint64(base[40:])
			copy(c.Second[:], base[48:80])
			copy(c.FirstID[:], base[80:112])
			copy(c.SecondID[:], base[112:144])
			copy(c.Derived[:], base[144:176])
			c.Witness = base64.StdEncoding.EncodeToString(witness)
		}
	}
	return pairs, true
}
