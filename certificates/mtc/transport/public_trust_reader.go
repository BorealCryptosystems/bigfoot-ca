// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"math"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
)

type publicTrustPreparation struct {
	policy    PublicTrustPolicyV2
	snapshot  truststate.Snapshot
	crl       truststate.CRLHighWater
	trust     certificate.Trust
	caRPC     *Client
	mirrorRPC *Client
}

// VerifiedPublicTrust binds a standalone verification to the exact v2 policy
// and durable current CRL, without requiring a landmark checkpoint.
type VerifiedPublicTrust struct {
	state    *truststate.Store
	snapshot truststate.Snapshot
	crl      truststate.CRLHighWater
	expires  int64
	trust    certificate.Trust
}

func (verified VerifiedPublicTrust) current() bool {
	if verified.state == nil || time.Now().Unix() >= verified.expires {
		return false
	}
	policy, crl, err := verified.state.PublicSnapshot()
	return err == nil && policy.Version == verified.snapshot.Version &&
		policy.Digest == verified.snapshot.Digest && crl == verified.crl
}

// VerifyStandalone checks a standalone MTC certificate under the current
// public policy and fresh CRL, then rechecks the durable state after use.
func (verified VerifiedPublicTrust) VerifyStandalone(der []byte) (
	*x509.Certificate, error,
) {
	if !verified.current() {
		return nil, ErrRemote
	}
	trust := verified.trust
	trust.Now = time.Now().UTC()
	cert, err := certificate.VerifyStandalone(der, trust)
	if err != nil {
		return nil, err
	}
	if !verified.current() {
		return nil, ErrRemote
	}
	return cert, nil
}

// OpenTrust reads the current CRL from the independently pinned URL and
// advances its high water only after issuer, signature and freshness checks.
func (client PublicDistributionClient) OpenTrust(ctx context.Context) (
	VerifiedPublicTrust, error,
) {
	prepared, err := client.preparePublicTrust(ctx)
	if err != nil {
		return VerifiedPublicTrust{}, err
	}
	return VerifiedPublicTrust{
		state: client.State, snapshot: prepared.snapshot,
		crl: prepared.crl, expires: prepared.policy.ExpiresAt,
		trust: prepared.trust,
	}, nil
}

func (client PublicDistributionClient) preparePublicTrust(ctx context.Context) (
	publicTrustPreparation, error,
) {
	if client.State == nil || ctx == nil || ctx.Err() != nil ||
		client.Timeout <= 0 || client.MaxPolicyBytes <= 0 ||
		client.MaxCheckpointBytes <= 0 ||
		client.MaxCheckpointBytes > math.MaxInt ||
		client.MaxLandmarkBytes <= 0 ||
		client.MaxLandmarkBytes > math.MaxInt ||
		client.MaxActiveLandmarks <= 0 || client.MaxTileRequests <= 0 ||
		client.MaxEntryBundleBytes <= 0 ||
		client.MaxCheckpointAge <= 0 || client.MaxFutureSkew < 0 {
		return publicTrustPreparation{}, errInput
	}
	snapshot, err := client.State.Snapshot()
	if err != nil {
		return publicTrustPreparation{}, ErrRemote
	}
	policy, trust, err := DecodePublicTrustPolicyV2(snapshot.Payload,
		time.Now().UTC(), client.MaxPolicyBytes)
	if err != nil || policy.PolicyVersion != snapshot.Version {
		return publicTrustPreparation{}, ErrRemote
	}
	identity, err := certificate.TrustStateIdentity(trust)
	if err != nil || identity != client.State.Identity() {
		return publicTrustPreparation{}, ErrRemote
	}
	roots, err := rootPool(policy.TransportRootsDER)
	if err != nil {
		return publicTrustPreparation{}, ErrRemote
	}
	tlsConfig := &tls.Config{
		MinVersion: tls.VersionTLS13, RootCAs: roots,
	}
	options := ClientOptions{
		Timeout:         client.Timeout,
		MaxRequestBytes: int64(client.MaxPolicyBytes),
		MaxResponseBytes: max(client.MaxCheckpointBytes,
			client.MaxLandmarkBytes, int64(policy.MaxCRLBytes),
			client.MaxEntryBundleBytes),
	}
	caRPC, err := NewPublicClient(policy.CAPrefixURL, tlsConfig, options)
	if err != nil {
		return publicTrustPreparation{}, ErrRemote
	}
	mirrorRPC, err := NewPublicClient(policy.MirrorPrefixURL, tlsConfig, options)
	if err != nil {
		return publicTrustPreparation{}, ErrRemote
	}
	crlRPC, err := NewPublicClient(policy.CRLURL, tlsConfig, options)
	if err != nil {
		return publicTrustPreparation{}, ErrRemote
	}
	der, highWater, err := fetchPublicCRL(ctx, crlRPC, trust, snapshot)
	if err != nil {
		return publicTrustPreparation{}, err
	}
	if err := client.State.AdvancePublicCRL(highWater); err != nil {
		return publicTrustPreparation{}, ErrRemote
	}
	current, currentCRL, err := client.State.PublicSnapshot()
	if err != nil || current.Version != snapshot.Version ||
		current.Digest != snapshot.Digest || currentCRL != highWater {
		return publicTrustPreparation{}, ErrRemote
	}
	trust, err = withPublicCRL(trust, der)
	if err != nil {
		return publicTrustPreparation{}, ErrRemote
	}
	return publicTrustPreparation{
		policy: policy, snapshot: snapshot, crl: highWater,
		trust: trust, caRPC: caRPC, mirrorRPC: mirrorRPC,
	}, nil
}
