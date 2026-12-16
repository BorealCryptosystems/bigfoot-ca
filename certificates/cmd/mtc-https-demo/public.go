// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math"
	"os"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

type demoPublicOptions struct {
	StateConfig         string
	StateAnchor         string
	MaxPolicyBytes      int64
	Timeout             time.Duration
	MaxCheckpointAge    time.Duration
	MaxFutureSkew       time.Duration
	MaxCheckpointBytes  int64
	MaxLandmarkBytes    int64
	MaxActiveLandmarks  int
	MaxTileRequests     int
	MaxEntryBundleBytes int64
}

func verifyPublicDemo(ctx context.Context, options demoPublicOptions,
	policy []byte, initial certificate.Trust, standalonePEM, relativePEM,
	relativeID []byte, relativeGroups [][]byte,
) (verifiedTrust certificate.Trust, result error) {
	if ctx == nil || ctx.Err() != nil || options.StateConfig == "" ||
		options.StateAnchor == "" || options.Timeout <= 0 ||
		options.MaxPolicyBytes <= 0 ||
		options.MaxPolicyBytes >= math.MaxInt ||
		options.MaxCheckpointAge <= 0 || options.MaxFutureSkew < 0 ||
		options.MaxCheckpointBytes <= 0 ||
		options.MaxCheckpointBytes >= math.MaxInt ||
		options.MaxLandmarkBytes <= 0 ||
		options.MaxLandmarkBytes >= math.MaxInt ||
		options.MaxActiveLandmarks <= 0 || options.MaxTileRequests <= 0 ||
		options.MaxEntryBundleBytes <= 0 ||
		options.MaxEntryBundleBytes >= math.MaxInt {
		return certificate.Trust{}, errors.New("public MTC bounds and state files are required")
	}
	for _, path := range []string{options.StateConfig, options.StateAnchor} {
		if _, err := os.Stat(path); err != nil {
			return certificate.Trust{}, err
		}
	}
	identity, err := certificate.TrustStateIdentity(initial)
	if err != nil {
		return certificate.Trust{}, err
	}
	state, err := truststate.Open(options.StateConfig,
		options.StateAnchor, identity, int(options.MaxPolicyBytes))
	if err != nil {
		return certificate.Trust{}, err
	}
	defer func() { result = errors.Join(result, state.Close()) }()
	snapshot, err := state.Snapshot()
	if err != nil || snapshot.Digest != sha256.Sum256(policy) ||
		!bytes.Equal(snapshot.Payload, policy) {
		return certificate.Trust{}, errors.New("MTC demo policy differs from the pinned state")
	}
	standaloneDER, err := firstDemoCertificate(standalonePEM)
	if err != nil {
		return certificate.Trust{}, err
	}
	relativeDER, err := firstDemoCertificate(relativePEM)
	if err != nil {
		return certificate.Trust{}, err
	}
	leaf, err := x509.ParseCertificate(relativeDER)
	if err != nil || leaf.SerialNumber == nil ||
		leaf.SerialNumber.Sign() <= 0 || leaf.SerialNumber.BitLen() > 64 ||
		uint16(leaf.SerialNumber.Uint64()>>48) != initial.LogNumber {
		return certificate.Trust{}, errors.New("invalid landmark MTC serial")
	}
	index := leaf.SerialNumber.Uint64() & (1<<48 - 1)
	if index >= merkle.MaxTreeSize {
		return certificate.Trust{}, errors.New("landmark MTC index is invalid")
	}
	reader := transport.PublicDistributionClient{
		State: state, Timeout: options.Timeout,
		MaxPolicyBytes:      int(options.MaxPolicyBytes),
		MaxCheckpointBytes:  options.MaxCheckpointBytes,
		MaxLandmarkBytes:    options.MaxLandmarkBytes,
		MaxActiveLandmarks:  options.MaxActiveLandmarks,
		MaxTileRequests:     options.MaxTileRequests,
		MaxEntryBundleBytes: options.MaxEntryBundleBytes,
		MaxCheckpointAge:    options.MaxCheckpointAge,
		MaxFutureSkew:       options.MaxFutureSkew,
	}
	requestContext, cancel := context.WithTimeout(ctx, options.Timeout)
	defer cancel()
	verified, err := reader.FetchTrustedSubtree(requestContext, index)
	if err != nil {
		return certificate.Trust{}, err
	}
	first, err := verified.VerifyStandalone(standaloneDER)
	if err != nil {
		return certificate.Trust{}, err
	}
	second, err := verified.Verify(relativeDER)
	if err != nil || first.SerialNumber.Cmp(second.SerialNumber) != 0 ||
		!bytes.Equal(first.RawTBSCertificate, second.RawTBSCertificate) {
		return certificate.Trust{}, errors.New("MTC representations differ")
	}
	if err := verified.VerifyProperties(relativeID, relativeGroups); err != nil {
		return certificate.Trust{}, err
	}
	return verified.CurrentTrust()
}

func firstDemoCertificate(bundle []byte) ([]byte, error) {
	block, _ := pem.Decode(bundle)
	if block == nil || block.Type != "CERTIFICATE" ||
		len(block.Headers) != 0 || len(block.Bytes) == 0 {
		return nil, errors.New("MTC bundle has no certificate leaf")
	}
	return block.Bytes, nil
}
