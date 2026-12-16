// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

// PublicDistributionClient validates only the endpoints pinned by its v2
// policy. It uses server-authenticated TLS without a client identity.
type PublicDistributionClient struct {
	State               *truststate.Store
	Timeout             time.Duration
	MaxPolicyBytes      int
	MaxCheckpointBytes  int64
	MaxLandmarkBytes    int64
	MaxActiveLandmarks  int
	MaxTileRequests     int
	MaxEntryBundleBytes int64
	MaxCheckpointAge    time.Duration
	MaxFutureSkew       time.Duration
}

// FetchTrustedSubtree compares the CA and independent mirror public views
// before promoting a checkpoint and returning a policy-bound verifier.
func (client PublicDistributionClient) FetchTrustedSubtree(ctx context.Context,
	index uint64,
) (VerifiedSubtree, error) {
	if client.State == nil || ctx == nil || ctx.Err() != nil ||
		index >= merkle.MaxTreeSize {
		return VerifiedSubtree{}, errInput
	}
	prepared, err := client.preparePublicTrust(ctx)
	if err != nil {
		return VerifiedSubtree{}, err
	}
	trust := prepared.trust
	caRPC := prepared.caRPC
	mirrorRPC := prepared.mirrorRPC
	origin, err := certificate.LogOrigin(trust.CAID, trust.LogNumber)
	if err != nil {
		return VerifiedSubtree{}, ErrRemote
	}
	mirrorHash := sha256.Sum256([]byte(origin))
	mirrorPath := "/" + hex.EncodeToString(mirrorHash[:])
	caPath := "/" + strconv.FormatUint(uint64(trust.LogNumber), 10)
	reader := DistributionClient{
		RPC: caRPC, MirrorRPC: mirrorRPC,
		MirrorLogPath: mirrorPath, State: client.State,
		LogNumber:           trust.LogNumber,
		MaxCheckpointBytes:  client.MaxCheckpointBytes,
		MaxLandmarkBytes:    client.MaxLandmarkBytes,
		MaxActiveLandmarks:  client.MaxActiveLandmarks,
		MaxTileRequests:     client.MaxTileRequests,
		MaxEntryBundleBytes: client.MaxEntryBundleBytes,
		MaxPolicyBytes:      client.MaxPolicyBytes,
		MaxCheckpointAge:    client.MaxCheckpointAge,
		MaxFutureSkew:       client.MaxFutureSkew,
	}
	caNote, err := reader.read(ctx, caPath+"/checkpoint",
		client.MaxCheckpointBytes, "text/plain; charset=utf-8")
	if err != nil {
		return VerifiedSubtree{}, err
	}
	mirrorReader := reader
	mirrorReader.RPC = mirrorRPC
	mirrorNote, err := mirrorReader.read(ctx,
		mirrorPath+"/checkpoint", client.MaxCheckpointBytes,
		"text/plain; charset=utf-8")
	if err != nil || !bytes.Equal(caNote, mirrorNote) {
		return VerifiedSubtree{}, ErrRemote
	}
	tree, landmarkNumber, err := reader.fetchTrustedSubtreeWithNote(
		ctx, trust, index, caNote)
	if err != nil {
		return VerifiedSubtree{}, err
	}
	current, currentCRL, err := client.State.PublicSnapshot()
	if err != nil || current.Version != prepared.snapshot.Version ||
		current.Digest != prepared.snapshot.Digest ||
		currentCRL != prepared.crl {
		return VerifiedSubtree{}, ErrRemote
	}
	return VerifiedSubtree{
		state: client.State, version: prepared.snapshot.Version,
		digest: prepared.snapshot.Digest, publicCRL: &prepared.crl,
		policyExpiry: prepared.policy.ExpiresAt, trust: trust,
		tree: tree, landmarkNumber: landmarkNumber,
	}, nil
}
