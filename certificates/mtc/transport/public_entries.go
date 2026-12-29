// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"bytes"
	"context"
	"encoding/binary"
	"strconv"

	"golang.org/x/mod/sumdb/tlog"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

// verifyPublicEntryBundle binds both public entry views to the authenticated
// checkpoint through its leaf hashes. The C2SP framing limits each entry to
// 65535 bytes and each tile to 256 entries.
func verifyPublicEntryBundle(ctx context.Context, client DistributionClient,
	source tlog.HashReader, treeSize, index uint64,
) error {
	if client.MirrorRPC == nil || client.MaxEntryBundleBytes <= 0 ||
		index >= treeSize || treeSize > merkle.MaxTreeSize {
		return errInput
	}
	tileIndex := index / 256
	base := tileIndex * 256
	width := min(uint64(256), treeSize-base)
	resource := "/tile/entries/" + tileIndexPath(tileIndex)
	if width < 256 {
		resource += ".p/" + strconv.FormatUint(width, 10)
	}
	caPath := "/" + strconv.FormatUint(uint64(client.LogNumber), 10)
	caBundle, err := client.read(ctx, caPath+resource,
		client.MaxEntryBundleBytes, "application/octet-stream")
	fallback := false
	if err == errMissingPublicObject && width < 256 {
		resource = "/tile/entries/" + tileIndexPath(tileIndex)
		caBundle, err = client.read(ctx, caPath+resource,
			client.MaxEntryBundleBytes, "application/octet-stream")
		fallback = err == nil
	}
	if err != nil {
		return err
	}
	mirror := client
	mirror.RPC = client.MirrorRPC
	mirrorBundle, err := mirror.read(ctx, client.MirrorLogPath+resource,
		client.MaxEntryBundleBytes, "application/octet-stream")
	if err != nil {
		return err
	}
	if !bytes.Equal(caBundle, mirrorBundle) {
		return ErrRemote
	}
	indexes := make([]int64, width)
	for offset := range indexes {
		indexes[offset] = tlog.StoredHashIndex(0, int64(base)+int64(offset))
	}
	hashes, err := source.ReadHashes(indexes)
	if err != nil {
		return err
	}
	if len(hashes) != len(indexes) {
		return ErrRemote
	}
	position := 0
	entryCount := int(width)
	if fallback {
		entryCount = 256
	}
	for offset := 0; offset < entryCount; offset++ {
		if len(caBundle)-position < 2 {
			return ErrRemote
		}
		length := int(binary.BigEndian.Uint16(caBundle[position:]))
		position += 2
		if length == 0 || length > len(caBundle)-position {
			return ErrRemote
		}
		if offset < len(hashes) &&
			tlog.Hash(merkle.LeafHash(caBundle[position:position+length])) != hashes[offset] {
			return ErrRemote
		}
		position += length
	}
	if position != len(caBundle) {
		return ErrRemote
	}
	return nil
}
