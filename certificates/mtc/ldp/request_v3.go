// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ldp

import (
	"encoding/hex"
	"net/url"
	"strconv"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

// Bounds apply to the raw query, relative object path and complete object,
// respectively. The approved URI budget applies independently to the URL.
const MaxQueryBytesV3 = 41
const MaxObjectPathBytesV3 = 108
const MaxObjectBytesV3 = 32768

// RequestV3 contains only the subtree exposed by the certificate.
type RequestV3 struct{ Subtree merkle.Interval }

// RequestURLV3 requires the same final segment as object retrieval.
func RequestURLV3(base string, limit int, q RequestV3) (*url.URL, error) {
	u, err := RequestURL(base, limit, q.Subtree)
	if err != nil {
		return nil, err
	}
	if !strings.HasSuffix(u.Path, "/ldp") || u.RawPath != "" {
		return nil, ErrEncoding
	}
	u.RawQuery = "v=3&" + u.RawQuery
	if len(u.String()) > limit || len(u.RawQuery) > MaxQueryBytesV3 {
		return nil, ErrLimit
	}
	return u, nil
}

// ParseRequestV3 rejects extra reader coordinates and alternate spellings.
func ParseRequestV3(raw string) (RequestV3, error) {
	if len(raw) > MaxQueryBytesV3 {
		return RequestV3{}, ErrLimit
	}
	tail, ok := strings.CutPrefix(raw, "v=3&")
	if !ok || !strings.HasPrefix(tail, "st=") {
		return RequestV3{}, ErrEncoding
	}
	r, e := ParseRequestRange(tail)
	return RequestV3{Subtree: r}, e
}

// ObjectRequest names a shared object within one snapshot. Only historical
// object paths carry the block number.
type ObjectRequest struct {
	Snapshot [32]byte
	Kind     string
	Block    uint64
}

func (r ObjectRequest) code() byte {
	if r.Snapshot == ([32]byte{}) || r.Block > maxUint48/512 {
		return 0
	}
	switch r.Kind {
	case "window":
		if r.Block == 0 {
			return 1
		}
	case "descriptor":
		return 2
	case "compact":
		return 3
	case "universal":
		return 4
	}
	return 0
}

func (r ObjectRequest) path() string {
	prefix := "continuity/v3/" + hex.EncodeToString(r.Snapshot[:]) + "/"
	if r.Kind == "window" {
		return prefix + r.Kind
	}
	return prefix + strconv.FormatUint(r.Block, 10) + "/" + r.Kind
}

// ParseObjectPath accepts canonical relative paths without query or fragment.
func ParseObjectPath(path string) (ObjectRequest, error) {
	var r ObjectRequest
	if len(path) > MaxObjectPathBytesV3 {
		return r, ErrLimit
	}
	fields := strings.Split(path, "/")
	if len(fields) != 4 && len(fields) != 5 || len(fields[2]) != 64 {
		return r, ErrEncoding
	}
	if _, err := hex.Decode(r.Snapshot[:], []byte(fields[2])); err != nil {
		return ObjectRequest{}, ErrEncoding
	}
	r.Kind = fields[len(fields)-1]
	if len(fields) == 5 {
		n, err := strconv.ParseUint(fields[3], 10, 39)
		if err != nil {
			return ObjectRequest{}, ErrEncoding
		}
		r.Block = n
	}
	if r.code() == 0 || path != r.path() {
		return ObjectRequest{}, ErrEncoding
	}
	return r, nil
}
