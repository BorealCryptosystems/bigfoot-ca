// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ldp

import (
	"net/url"
	"strconv"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

// RequestURL appends exactly one canonical st and ed parameter to an
// operator-approved base URI. ParseBaseURI alone does not approve an origin.
func RequestURL(baseURI string, maxURIBytes int,
	subtree merkle.Interval,
) (*url.URL, error) {
	if subtree.Start == subtree.End || subtree.End > maxUint48 ||
		!merkle.ValidSubtree(subtree.Start, subtree.End) {
		return nil, ErrEncoding
	}
	base, err := ParseBaseURI(baseURI, maxURIBytes)
	if err != nil {
		return nil, err
	}
	base.RawQuery = "st=" + strconv.FormatUint(subtree.Start, 10) +
		"&ed=" + strconv.FormatUint(subtree.End, 10)
	if len(base.String()) > maxURIBytes {
		return nil, ErrLimit
	}
	return base, nil
}

// ParseRequestRange accepts only the two unique shortest-decimal query
// parameters from LDP -00. The HTTP handler must separately check method,
// resource path, transport and its request-size limit.
func ParseRequestRange(rawQuery string) (merkle.Interval, error) {
	if len(rawQuery) == 0 || len(rawQuery) > 40 {
		return merkle.Interval{}, ErrLimit
	}
	parts := strings.Split(rawQuery, "&")
	if len(parts) != 2 {
		return merkle.Interval{}, ErrEncoding
	}
	var start, end uint64
	var hasStart, hasEnd bool
	for _, part := range parts {
		name, value, found := strings.Cut(part, "=")
		if !found || value == "" || len(value) > 15 ||
			len(value) > 1 && value[0] == '0' {
			return merkle.Interval{}, ErrEncoding
		}
		for _, digit := range value {
			if digit < '0' || digit > '9' {
				return merkle.Interval{}, ErrEncoding
			}
		}
		number, err := strconv.ParseUint(value, 10, 48)
		if err != nil {
			return merkle.Interval{}, ErrEncoding
		}
		switch name {
		case "st":
			if hasStart {
				return merkle.Interval{}, ErrEncoding
			}
			start, hasStart = number, true
		case "ed":
			if hasEnd {
				return merkle.Interval{}, ErrEncoding
			}
			end, hasEnd = number, true
		default:
			return merkle.Interval{}, ErrEncoding
		}
	}
	if !hasStart || !hasEnd || start == end ||
		!merkle.ValidSubtree(start, end) {
		return merkle.Interval{}, ErrEncoding
	}
	return merkle.Interval{Start: start, End: end}, nil
}
