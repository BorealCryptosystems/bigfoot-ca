// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"encoding/base64"
	"encoding/binary"
)

func encodeGenerationSecurity(record generationSecurity, limits generationRecordLimits) ([]byte, error) {
	if len(record.Heads) > limits.MaxHeads || len(record.Ranges) > limits.MaxRanges {
		return nil, ErrState
	}
	if _, err := limits.baseBytes(); err != nil {
		return nil, err
	}
	size, err := securityBytes(generationRecordFixedBytes+journalBytes*len(record.Heads)+generationRangeBytes*len(record.Ranges), record.Heads, false)
	if err != nil {
		return nil, err
	}
	if err := record.validate(limits); err != nil {
		return nil, err
	}
	data := make([]byte, 0, size)
	data = append(data, generationSecurityFormat)
	data = append(data, record.Identity[:]...)
	data = binary.BigEndian.AppendUint64(data, record.Version)
	data = append(data, record.Digest[:]...)
	data = append(data, byte(record.Revocation))
	if record.CRL == nil {
		data = append(data, make([]byte, 41)...)
	} else {
		data = append(data, 1)
		data = binary.BigEndian.AppendUint64(data, record.CRL.Number)
		data = append(data, record.CRL.DERHash[:]...)
	}
	data = append(data, byte(record.Assurance.Mode))
	data = append(data, record.Assurance.SPKI[:]...)
	data = binary.BigEndian.AppendUint16(data, uint16(len(record.Heads)))
	for _, head := range record.Heads {
		data, err = appendJournal(data, head)
		if err != nil {
			return nil, err
		}
	}
	data = binary.BigEndian.AppendUint32(data, uint32(len(record.Ranges)))
	for _, interval := range record.Ranges {
		data = binary.BigEndian.AppendUint64(data, interval.Start)
		data = append(data, interval.End[:]...)
	}
	if len(data) != size {
		return nil, ErrState
	}
	return data, nil
}

func appendPosition(data []byte, size uint64, root [32]byte) []byte {
	data = binary.BigEndian.AppendUint64(data, size)
	return append(data, root[:]...)
}

func appendJournal(data []byte, h generationHead) ([]byte, error) {
	data = binary.BigEndian.AppendUint16(data, h.Log)
	data = appendPosition(data, h.Size, h.Root)
	if h.Attestation == ([32]byte{}) {
		data = append(data, 0)
	} else {
		data = append(data, 1)
		data = append(data, h.Attestation[:]...)
	}
	if h.Incomplete {
		data = append(data, 1)
	} else {
		data = append(data, 0)
	}
	if h.PMax == (GenerationHead{}) {
		data = append(data, 0)
	} else {
		data = append(data, 1)
		data = appendPosition(data, h.PMax.Size, h.PMax.Root)
	}
	data, err := appendPairs(data, h.pairs())
	if err != nil {
		return nil, err
	}
	data = binary.BigEndian.AppendUint16(data, uint16(len(h.Resolved)))
	for _, r := range h.Resolved {
		if r.Resume.Log != h.Log {
			return nil, ErrState
		}
		data = appendPosition(data, r.Resume.Size, r.Resume.Root)
		data = append(data, r.Decision[:]...)
		if r.Scope == (HistoricalScope{}) {
			data = append(data, 0)
		} else {
			s := r.Scope
			if s.Rejected.Log != h.Log || s.Cutoff <= 0 {
				return nil, ErrState
			}
			data = append(data, 1)
			data = appendPosition(data, s.Rejected.Size, s.Rejected.Root)
			data = append(data, s.Relations)
			data = binary.BigEndian.AppendUint64(data, uint64(s.Cutoff))
			data = append(data, s.Key[:]...)
		}
		data, err = appendPairs(data, r.Pairs)
		if err != nil {
			return nil, err
		}
	}
	return data, nil
}

func appendPairs(data []byte, pairs []HeadConflict) ([]byte, error) {
	data = binary.BigEndian.AppendUint16(data, uint16(len(pairs)))
	for _, c := range pairs {
		data = appendPosition(data, c.Size, c.First)
		data = appendPosition(data, c.SecondSize, c.Second)
		data = append(data, c.FirstID[:]...)
		data = append(data, c.SecondID[:]...)
		data = append(data, c.Derived[:]...)
		n := len(data)
		data = append(data, 0)
		if c.Witness != "" {
			var err error
			data, err = base64.StdEncoding.Strict().AppendDecode(data, []byte(c.Witness))
			if err != nil {
				return nil, ErrState
			}
			data[n] = byte((len(data) - n - 1) / 32)
		}
	}
	return data, nil
}
