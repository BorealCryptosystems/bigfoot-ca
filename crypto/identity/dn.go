// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package identity

import (
	"bytes"
	"crypto/sha256"
	"encoding/asn1"
	"errors"
	"slices"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"golang.org/x/crypto/cryptobyte"
	der "golang.org/x/crypto/cryptobyte/asn1"
)

// ErrInvalidDN indicates a malformed, unsupported, ambiguous or oversized
// issuer name. A caller must abort the assignment, even for byte-identical
// names, when either operand fails to parse.
var ErrInvalidDN = errors.New("identity: invalid or unsupported issuer distinguished name")

// DistinguishedName keeps the original Name DER and a separate comparison
// form. The zero value is invalid. Use Equal for semantic comparison.
type DistinguishedName struct {
	raw       []byte
	canonical []byte
}

// RawDER returns an owned copy of the exact original Name DER.
func (n DistinguishedName) RawDER() []byte {
	return bytes.Clone(n.raw)
}

// Canonical returns an owned copy of the versioned comparison tuple. It
// retains RDN order and boundaries, independently sorting each RDN's members.
func (n DistinguishedName) Canonical() []byte {
	return bytes.Clone(n.canonical)
}

// Digest returns the SHA-256 index of the comparison tuple. A digest match
// must be confirmed by Equal before treating two names as identical. The
// invalid zero value returns the zero digest.
func (n DistinguishedName) Digest() [sha256.Size]byte {
	if len(n.canonical) == 0 {
		return [sha256.Size]byte{}
	}
	return sha256.Sum256(n.canonical)
}

// Equal compares two valid issuer names using their full comparison tuples.
// A zero value never compares equal, including to another zero value.
func (n DistinguishedName) Equal(other DistinguishedName) bool {
	return len(n.canonical) != 0 && bytes.Equal(n.canonical, other.canonical)
}

const (
	dnMaxBytes      = 64 << 10
	dnMaxAttributes = 256
)

// ParseDN reads one nonempty issuer Name (RFC 5280 §7.1), up to 64 KiB DER
// and 256 attributes in total. It applies composite.PrepareDirectoryValue
// and rejects empty RDNs, duplicate normalized members of an RDN, unknown
// matching rules and noncanonical DER. It does not retain the input buffer.
// Use the original RawSubject or RawIssuer, never a rendered pkix.Name.
func ParseDN(rawDER []byte) (DistinguishedName, error) {
	input := cryptobyte.String(rawDER)
	var sequence cryptobyte.String
	if len(input) > dnMaxBytes || !input.ReadASN1(&sequence, der.SEQUENCE) || !input.Empty() || sequence.Empty() {
		return DistinguishedName{}, ErrInvalidDN
	}
	var rdns [][]byte
	remaining := dnMaxAttributes
	for !sequence.Empty() {
		var set cryptobyte.String
		if !sequence.ReadASN1(&set, der.SET) || set.Empty() {
			return DistinguishedName{}, ErrInvalidDN
		}
		members, ok := dnMembers(set, remaining)
		if !ok {
			return DistinguishedName{}, ErrInvalidDN
		}
		remaining -= len(members)
		rdn := tuple("bigfoot/rdn/v1", members...)
		if len(rdn) == 0 {
			return DistinguishedName{}, ErrInvalidDN
		}
		rdns = append(rdns, rdn)
	}
	canonical := tuple("bigfoot/dn/v1", rdns...)
	if len(canonical) == 0 {
		return DistinguishedName{}, ErrInvalidDN
	}
	return DistinguishedName{
		raw:       bytes.Clone(rawDER),
		canonical: canonical,
	}, nil
}

func dnMembers(set cryptobyte.String, remaining int) ([][]byte, bool) {
	var members [][]byte
	var previous []byte
	for !set.Empty() {
		start := set
		var pair cryptobyte.String
		if len(members) >= remaining || !set.ReadASN1(&pair, der.SEQUENCE) {
			return nil, false
		}
		// DER orders the original encodings. Case folding and removing
		// insignificant spaces can change that order for comparison.
		encoded := start[:len(start)-len(set)]
		if bytes.Compare(previous, encoded) >= 0 {
			return nil, false
		}
		previous = encoded
		member, ok := dnMember(pair)
		if !ok {
			return nil, false
		}
		members = append(members, member)
	}
	slices.SortFunc(members, bytes.Compare)
	for i := 1; i < len(members); i++ {
		if bytes.Equal(members[i-1], members[i]) {
			return nil, false
		}
	}
	return members, true
}

func dnMember(pair cryptobyte.String) ([]byte, bool) {
	var oid asn1.ObjectIdentifier
	var value cryptobyte.String
	var tag der.Tag
	// All supported attribute OIDs fit in ten DER content octets.
	original := pair
	if len(pair) < 2 || pair[1] > 10 || !pair.ReadASN1ObjectIdentifier(&oid) {
		return nil, false
	}
	typeDER := original[:len(original)-len(pair)]
	if !pair.ReadAnyASN1(&value, &tag) || !pair.Empty() {
		return nil, false
	}
	prepared, ok := composite.PrepareDirectoryValue(oid, int(tag), value)
	if !ok {
		return nil, false
	}
	member := tuple("bigfoot/ava/v1", typeDER, []byte(prepared))
	return member, len(member) != 0
}
