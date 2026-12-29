// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ldp

import (
	"net/url"
	"strconv"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

// RequestV2 selects one certificate subtree and optionally the size of a local
// accepted head. Zero HeadSize means no local head, never a transmitted hs=0.
// The local root is deliberately absent from this untrusted request.
type RequestV2 struct {
	Subtree  merkle.Interval
	HeadSize uint64
}

func (request RequestV2) valid() bool {
	return request.Subtree.Start < request.Subtree.End &&
		request.Subtree.End <= merkle.MaxTreeSize &&
		merkle.ValidSubtree(request.Subtree.Start, request.Subtree.End) &&
		request.HeadSize <= merkle.MaxTreeSize
}

// RequestURLV2 explicitly selects the experimental version; it never probes
// another protocol. The complete URI and its 60-byte query are independently
// bounded. The caller must separately approve the destination.
func RequestURLV2(baseURI string, maxURIBytes int, request RequestV2) (*url.URL, error) {
	if !request.valid() {
		return nil, ErrEncoding
	}
	base, err := ParseBaseURI(baseURI, maxURIBytes)
	if err != nil {
		return nil, err
	}
	base.RawQuery = "v=2&st=" + strconv.FormatUint(request.Subtree.Start, 10) +
		"&ed=" + strconv.FormatUint(request.Subtree.End, 10)
	if request.HeadSize != 0 {
		base.RawQuery += "&hs=" + strconv.FormatUint(request.HeadSize, 10)
	}
	if len(base.RawQuery) > 60 || len(base.String()) > maxURIBytes {
		return nil, ErrLimit
	}
	return base, nil
}

// ParseRequestV2 requires unique shortest decimal values and explicit v=2.
// Percent encoding, unknown fields, empty values and a transmitted hs=0 fail.
func ParseRequestV2(raw string) (RequestV2, error) {
	if len(raw) == 0 || len(raw) > 60 {
		return RequestV2{}, ErrLimit
	}
	parts := strings.Split(raw, "&")
	if len(parts) != 3 && len(parts) != 4 {
		return RequestV2{}, ErrEncoding
	}
	values := make(map[string]uint64, 4)
	for _, part := range parts {
		name, value, found := strings.Cut(part, "=")
		if !found || value == "" || len(value) > 15 || len(value) > 1 && value[0] == '0' {
			return RequestV2{}, ErrEncoding
		}
		if name != "v" && name != "st" && name != "ed" && name != "hs" {
			return RequestV2{}, ErrEncoding
		}
		if _, duplicate := values[name]; duplicate {
			return RequestV2{}, ErrEncoding
		}
		for _, digit := range value {
			if digit < '0' || digit > '9' {
				return RequestV2{}, ErrEncoding
			}
		}
		number, err := strconv.ParseUint(value, 10, 48)
		if err != nil {
			return RequestV2{}, ErrEncoding
		}
		values[name] = number
	}
	_, start := values["st"]
	_, end := values["ed"]
	head, hasHead := values["hs"]
	result := RequestV2{Subtree: merkle.Interval{Start: values["st"], End: values["ed"]}, HeadSize: head}
	if values["v"] != 2 || !start || !end || hasHead && head == 0 || !result.valid() {
		return RequestV2{}, ErrEncoding
	}
	return result, nil
}
