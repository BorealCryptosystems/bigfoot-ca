// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"strconv"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

// MarshalActiveLandmarks encodes the C2SP mtc-tlog v0.2.0 landmarks resource.
// Items are newest first and include exactly one expired predecessor.
func MarshalActiveLandmarks(latest uint64, items []Landmark, now time.Time) ([]byte, error) {
	if now.IsZero() || len(items) == 0 || latest > merkle.MaxTreeSize ||
		uint64(len(items)) > latest+1 {
		return nil, ErrCorrupt
	}
	var out []byte
	out = strconv.AppendUint(out, latest, 10)
	out = append(out, '\n')
	for i, item := range items {
		if item.Number != latest-uint64(i) || item.Size > merkle.MaxTreeSize ||
			item.Expires < 0 || item.Expires > 0 && item.Size == 0 {
			return nil, ErrCorrupt
		}
		if i > 0 && (item.Size >= items[i-1].Size ||
			item.Expires > items[i-1].Expires) {
			return nil, ErrCorrupt
		}
		if i < len(items)-1 && item.Expires < now.Unix() ||
			i == len(items)-1 && item.Expires >= now.Unix() {
			return nil, ErrCorrupt
		}
		if item.Number == 0 && (item.Size != 0 || item.Expires != 0) ||
			item.Number > 0 && item.Size == 0 {
			return nil, ErrCorrupt
		}
		out = strconv.AppendUint(out, item.Size, 10)
		out = append(out, ' ')
		out = strconv.AppendInt(out, item.Expires, 10)
		out = append(out, '\n')
	}
	return out, nil
}

func parseCanonicalUint(value []byte) (uint64, bool) {
	if len(value) == 0 || len(value) > 1 && value[0] == '0' {
		return 0, false
	}
	for _, digit := range value {
		if digit < '0' || digit > '9' {
			return 0, false
		}
	}
	parsed, err := strconv.ParseUint(string(value), 10, 64)
	return parsed, err == nil
}

// ParseActiveLandmarks enforces the exact C2SP text form and configurable
// resource limits before accepting distribution data from another process.
func ParseActiveLandmarks(data []byte, now time.Time, maxBytes, maxActive int) (
	uint64, []Landmark, error,
) {
	if now.IsZero() || maxBytes <= 0 || maxActive <= 0 || len(data) == 0 ||
		len(data) > maxBytes || data[len(data)-1] != '\n' {
		return 0, nil, ErrCorrupt
	}
	lines := bytes.Split(data[:len(data)-1], []byte{'\n'})
	if len(lines) < 2 || len(lines)-2 > maxActive {
		return 0, nil, ErrLimit
	}
	latest, ok := parseCanonicalUint(lines[0])
	if !ok || latest > merkle.MaxTreeSize || uint64(len(lines)-1) > latest+1 {
		return 0, nil, ErrCorrupt
	}
	items := make([]Landmark, 0, len(lines)-1)
	for i, line := range lines[1:] {
		parts := bytes.Split(line, []byte{' '})
		if len(parts) != 2 {
			return 0, nil, ErrCorrupt
		}
		size, sizeOK := parseCanonicalUint(parts[0])
		expiry, expiryOK := parseCanonicalUint(parts[1])
		if !sizeOK || !expiryOK || expiry > uint64(^uint64(0)>>1) {
			return 0, nil, ErrCorrupt
		}
		items = append(items, Landmark{
			Number: latest - uint64(i), Size: size, Expires: int64(expiry),
		})
	}
	canonical, err := MarshalActiveLandmarks(latest, items, now)
	if err != nil || !bytes.Equal(canonical, data) {
		return 0, nil, ErrCorrupt
	}
	return latest, items, nil
}
