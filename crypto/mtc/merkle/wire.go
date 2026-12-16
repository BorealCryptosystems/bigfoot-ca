// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package merkle

import (
	"encoding/binary"
	"errors"
	"math/bits"
)

const (
	maxVector16 = (1 << 16) - 1
	maxVector24 = (1 << 24) - 1
)

var ErrEncoding = errors.New("mtc merkle: invalid wire encoding")
var ErrLimit = errors.New("mtc merkle: input exceeds limit")

type Extension struct {
	Type uint16
	Data []byte
}

type Cosignature struct {
	ID        []byte
	Signature []byte
}

type Proof struct {
	Extensions []Extension
	Subtree    Interval
	Inclusion  []Hash
	Signatures []Cosignature
}

// LogEntry holds the opaque TBSCertificateLogEntry contents octets. Parsing
// its ASN.1 semantics belongs to the certificate layer, not the Merkle layer.
type LogEntry struct {
	Extensions []Extension
	Type       uint16
	Data       []byte
}

type decoder struct {
	data []byte
	pos  int
}

func (d *decoder) take(n int) ([]byte, error) {
	if n < 0 || n > len(d.data)-d.pos {
		return nil, ErrEncoding
	}
	out := d.data[d.pos : d.pos+n]
	d.pos += n
	return out, nil
}

func (d *decoder) number(n int) (uint64, error) {
	b, err := d.take(n)
	if err != nil {
		return 0, err
	}
	var value uint64
	for _, octet := range b {
		value = value<<8 | uint64(octet)
	}
	return value, nil
}

func (d *decoder) vector(width int) ([]byte, error) {
	n, err := d.number(width)
	if err != nil {
		return nil, err
	}
	return d.take(int(n))
}

func (d *decoder) done() bool { return d.pos == len(d.data) }

func decodeExtensions(data []byte) ([]Extension, error) {
	d := decoder{data: data}
	var result []Extension
	var prior uint16
	for !d.done() {
		typ, err := d.number(2)
		if err != nil {
			return nil, err
		}
		if len(result) > 0 && uint16(typ) <= prior {
			return nil, ErrEncoding
		}
		body, err := d.vector(2)
		if err != nil {
			return nil, err
		}
		result = append(result, Extension{Type: uint16(typ), Data: append([]byte(nil), body...)})
		prior = uint16(typ)
	}
	return result, nil
}

func encodeExtensions(extensions []Extension) ([]byte, error) {
	var data []byte
	var prior uint16
	for i, extension := range extensions {
		if i > 0 && extension.Type <= prior || len(extension.Data) > maxVector16 {
			return nil, ErrEncoding
		}
		if len(data)+4+len(extension.Data) > maxVector16 {
			return nil, ErrLimit
		}
		var prefix [4]byte
		binary.BigEndian.PutUint16(prefix[:2], extension.Type)
		binary.BigEndian.PutUint16(prefix[2:], uint16(len(extension.Data)))
		data = append(data, prefix[:]...)
		data = append(data, extension.Data...)
		prior = extension.Type
	}
	return data, nil
}

func appendNumber(dst []byte, value uint64, width int) []byte {
	for shift := (width - 1) * 8; shift >= 0; shift -= 8 {
		dst = append(dst, byte(value>>shift))
	}
	return dst
}

func appendVector(dst, value []byte, width int) []byte {
	dst = appendNumber(dst, uint64(len(value)), width)
	return append(dst, value...)
}

// ParseLogEntry applies the MTC -09 maximum of 65,535 bytes to the complete
// entry. Unknown entry types remain opaque so future extensions can be logged.
func ParseLogEntry(data []byte) (LogEntry, error) {
	if len(data) > maxVector16 {
		return LogEntry{}, ErrLimit
	}
	d := decoder{data: data}
	extensionsWire, err := d.vector(2)
	if err != nil {
		return LogEntry{}, err
	}
	extensions, err := decodeExtensions(extensionsWire)
	if err != nil {
		return LogEntry{}, err
	}
	typ, err := d.number(2)
	if err != nil {
		return LogEntry{}, err
	}
	if (typ == 0 && !d.done()) || (typ == 1 && d.done()) {
		return LogEntry{}, ErrEncoding
	}
	return LogEntry{Extensions: extensions, Type: uint16(typ), Data: append([]byte(nil), d.data[d.pos:]...)}, nil
}

func MarshalLogEntry(entry LogEntry) ([]byte, error) {
	extensions, err := encodeExtensions(entry.Extensions)
	if err != nil {
		return nil, err
	}
	if (entry.Type == 0 && len(entry.Data) != 0) || (entry.Type == 1 && len(entry.Data) == 0) {
		return nil, ErrEncoding
	}
	if 2+len(extensions)+2+len(entry.Data) > maxVector16 {
		return nil, ErrLimit
	}
	out := appendVector(nil, extensions, 2)
	out = appendNumber(out, uint64(entry.Type), 2)
	return append(out, entry.Data...), nil
}

func cosignerLess(a, b []byte) bool {
	if len(a) != len(b) {
		return len(a) < len(b)
	}
	for i := range a {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return false
}

// ParseProof enforces the caller's effective input and signer-count limits
// before copying variable-length fields. Both limits must be supplied by the
// protocol boundary; a wire-size cap alone does not bound allocation count.
func ParseProof(data []byte, maxBytes, maxSignatures int) (Proof, error) {
	if maxBytes < 0 || maxSignatures < 0 || len(data) > maxBytes {
		return Proof{}, ErrLimit
	}
	d := decoder{data: data}
	extensionsWire, err := d.vector(2)
	if err != nil {
		return Proof{}, err
	}
	extensions, err := decodeExtensions(extensionsWire)
	if err != nil {
		return Proof{}, err
	}
	start, err := d.number(6)
	if err != nil {
		return Proof{}, err
	}
	end, err := d.number(6)
	if err != nil || !ValidSubtree(start, end) || start == end {
		return Proof{}, ErrEncoding
	}
	inclusionWire, err := d.vector(2)
	if err != nil {
		return Proof{}, err
	}
	if len(inclusionWire)%32 != 0 || len(inclusionWire)/32 > bits.Len64(end-start-1) {
		return Proof{}, ErrEncoding
	}
	inclusion := make([]Hash, len(inclusionWire)/32)
	for i := range inclusion {
		copy(inclusion[i][:], inclusionWire[i*32:(i+1)*32])
	}
	signaturesWire, err := d.vector(3)
	if err != nil || !d.done() {
		return Proof{}, ErrEncoding
	}
	s := decoder{data: signaturesWire}
	var signatures []Cosignature
	for !s.done() {
		if len(signatures) >= maxSignatures {
			return Proof{}, ErrLimit
		}
		id, err := s.vector(1)
		if err != nil || len(id) == 0 {
			return Proof{}, ErrEncoding
		}
		if len(signatures) > 0 && !cosignerLess(signatures[len(signatures)-1].ID, id) {
			return Proof{}, ErrEncoding
		}
		signature, err := s.vector(2)
		if err != nil {
			return Proof{}, err
		}
		signatures = append(signatures, Cosignature{
			ID: append([]byte(nil), id...), Signature: append([]byte(nil), signature...),
		})
	}
	return Proof{Extensions: extensions, Subtree: Interval{start, end}, Inclusion: inclusion, Signatures: signatures}, nil
}

func MarshalProof(proof Proof) ([]byte, error) {
	if !ValidSubtree(proof.Subtree.Start, proof.Subtree.End) || proof.Subtree.Start == proof.Subtree.End || len(proof.Inclusion) > bits.Len64(proof.Subtree.End-proof.Subtree.Start-1) {
		return nil, ErrEncoding
	}
	extensions, err := encodeExtensions(proof.Extensions)
	if err != nil {
		return nil, err
	}
	var signatures []byte
	for i, signature := range proof.Signatures {
		if len(signature.ID) == 0 || len(signature.ID) > 255 || len(signature.Signature) > maxVector16 {
			return nil, ErrEncoding
		}
		if i > 0 && !cosignerLess(proof.Signatures[i-1].ID, signature.ID) {
			return nil, ErrEncoding
		}
		if len(signatures)+1+len(signature.ID)+2+len(signature.Signature) > maxVector24 {
			return nil, ErrLimit
		}
		signatures = appendVector(signatures, signature.ID, 1)
		signatures = appendVector(signatures, signature.Signature, 2)
	}
	out := appendVector(nil, extensions, 2)
	out = appendNumber(out, proof.Subtree.Start, 6)
	out = appendNumber(out, proof.Subtree.End, 6)
	inclusion := make([]byte, 0, len(proof.Inclusion)*32)
	for _, hash := range proof.Inclusion {
		inclusion = append(inclusion, hash[:]...)
	}
	out = appendVector(out, inclusion, 2)
	return appendVector(out, signatures, 3), nil
}
