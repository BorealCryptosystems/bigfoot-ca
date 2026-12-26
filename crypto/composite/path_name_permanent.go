// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"bytes"
	"encoding/asn1"
	"unicode/utf8"
)

// Only the explicitly supported otherName forms may enter a path. Permanent
// identifiers require an explicit nonempty UTF8String and no assigner, matching
// the attested issuance contract. Other encodings remain unsupported.
func pathReadOtherName(encoded []byte) (pathName, error) {
	oid, rest, err := readElement(encoded)
	if err != nil {
		return pathName{}, ErrChain
	}
	var parsed asn1.ObjectIdentifier
	trailing, err := asn1.Unmarshal(oid.full, &parsed)
	if err != nil || len(trailing) != 0 {
		return pathName{}, ErrChain
	}
	if !parsed.Equal(asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 8, 3}) {
		return pathReadSmtpUTF8Mailbox(encoded)
	}
	explicit, rest, err := readElement(rest)
	if err != nil || len(rest) != 0 || explicit.tag != 0xa0 {
		return pathName{}, ErrChain
	}
	fields, err := splitSequence(explicit.value)
	if err != nil || len(fields) != 1 || fields[0].tag != 0x0c ||
		len(fields[0].value) == 0 || !utf8.Valid(fields[0].value) {
		return pathName{}, ErrChain
	}
	return pathName{
		tag:   0xa0,
		value: bytes.Clone(encoded),
	}, nil
}
