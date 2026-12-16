// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
)

type mtcLifecycleOptions struct {
	statePath        string
	anchorPath       string
	policyDigest     [32]byte
	client           transport.DistributionClient
	maxProofBytes    int64
	maxHeaderBytes   int64
	maxProofAge      time.Duration
	proofClockSkew   time.Duration
	maxReplayRecords int
}

type mtcLifecycleValidator struct {
	trust        certificate.Trust
	distribution transport.DistributionClient
	options      mtcLifecycleOptions
}

func loadMTCLifecycleOptions(source *config.MTCConfig,
	baseTLS *tls.Config, roots *x509.CertPool, password []byte,
	readers [][32]byte,
) (*mtcLifecycleOptions, error) {
	if source == nil || source.Lifecycle == nil || source.Distribution == nil ||
		baseTLS == nil || roots == nil {
		return nil, errMTCServices
	}
	selected := source.Lifecycle
	identity, err := loadMTCClientIdentity(selected.ClientCert,
		selected.ClientKey, password)
	if err != nil {
		return nil, err
	}
	fingerprint := sha256.Sum256(identity.Certificate[0])
	var allowed bool
	for _, reader := range readers {
		if reader == fingerprint {
			allowed = true
		}
	}
	if !allowed {
		return nil, errors.New("MTC lifecycle client is not an authorized distribution reader")
	}
	readerTLS := mtcClientTLS(baseTLS, roots, identity)
	host, port, err := net.SplitHostPort(source.Distribution.Address)
	if err != nil {
		return nil, err
	}
	if source.Distribution.ServerName != "" {
		host = source.Distribution.ServerName
	}
	rpc, err := transport.NewClient("https://"+net.JoinHostPort(host, port),
		readerTLS, transport.ClientOptions{
			Timeout:          source.TransportTimeout.Duration,
			MaxRequestBytes:  source.TransportMaxRequestBytes,
			MaxResponseBytes: int64(source.Distribution.MaxResponseBytes),
		})
	if err != nil {
		return nil, err
	}
	var expected [32]byte
	copy(expected[:], selected.PolicyDigest)
	return &mtcLifecycleOptions{
		statePath: selected.StatePath, anchorPath: selected.AnchorPath,
		policyDigest: expected,
		client: transport.DistributionClient{
			RPC: rpc, LogNumber: source.LogNumber,
			MaxCheckpointBytes: selected.MaxCheckpointBytes,
			MaxLandmarkBytes:   selected.MaxLandmarkBytes,
			MaxActiveLandmarks: selected.MaxActiveLandmarks,
			MaxTileRequests:    selected.MaxTileRequests,
			MaxPolicyBytes:     selected.MaxPolicyBytes,
			MaxCheckpointAge:   selected.MaxCheckpointAge.Duration,
			MaxFutureSkew:      selected.MaxFutureSkew.Duration,
		},
		maxProofBytes:    selected.MaxProofBytes,
		maxHeaderBytes:   selected.MaxProofHeaderBytes,
		maxProofAge:      selected.MaxProofLifetime.Duration,
		proofClockSkew:   selected.ProofClockSkew.Duration,
		maxReplayRecords: selected.MaxReplayRecords,
	}, nil
}

func openMTCLifecycleValidator(trust certificate.Trust,
	options mtcLifecycleOptions,
) (*mtcLifecycleValidator, *truststate.Store, error) {
	trust.Now = time.Now().UTC()
	identity, err := certificate.TrustStateIdentity(trust)
	if err != nil {
		return nil, nil, err
	}
	policy, err := transport.EncodeTrustPolicy(trust, nil)
	if err != nil || sha256.Sum256(policy) != options.policyDigest {
		return nil, nil, errors.New("MTC lifecycle trust policy differs from pinned digest")
	}
	state, err := truststate.Open(options.statePath, options.anchorPath,
		identity, options.client.MaxPolicyBytes)
	if err != nil {
		return nil, nil, err
	}
	validator := transport.ValidateTrustPolicyForIdentity(identity,
		options.client.MaxPolicyBytes)
	snapshot, err := state.Snapshot()
	if err != nil {
		if err = state.Bootstrap(1, options.policyDigest, policy,
			validator); err != nil {
			_ = state.Close()
			return nil, nil, err
		}
	} else if snapshot.Version != 1 || snapshot.Digest != options.policyDigest ||
		!bytes.Equal(snapshot.Payload, policy) {
		_ = state.Close()
		return nil, nil, errors.New("MTC lifecycle trust state differs from CA configuration")
	}
	options.client.State = state
	return &mtcLifecycleValidator{
		trust: trust, distribution: options.client, options: options,
	}, state, nil
}

// VerifyPrevious validates the exact presented MTC representation. Expiry of
// the old leaf alone is left to the ACME provisioner; all Merkle and chain
// checks remain mandatory. The caller also checks revocation and possession.
func (v *mtcLifecycleValidator) VerifyPrevious(ctx context.Context,
	der []byte,
) (*x509.Certificate, error) {
	if v == nil || ctx == nil || ctx.Err() != nil || len(der) == 0 {
		return nil, errMTCUnavailable
	}
	trust := v.trust
	trust.Now = time.Now().UTC()
	form, err := certificate.ParseRepresentation(der, trust.Limits)
	if err != nil {
		return nil, err
	}
	switch form {
	case certificate.RepresentationStandalone:
		return certificate.VerifyStandaloneForLifecycle(der, trust)
	case certificate.RepresentationLandmarkRelative:
		if v.distribution.State == nil {
			return nil, errMTCUnavailable
		}
		identity, err := certificate.TrustStateIdentity(trust)
		if err != nil || v.distribution.State.Identity() != identity {
			return nil, errMTCUnavailable
		}
		parsed, err := x509.ParseCertificate(der)
		if err != nil || parsed.SerialNumber == nil ||
			parsed.SerialNumber.Sign() < 0 ||
			parsed.SerialNumber.BitLen() > 64 {
			return nil, errMTCUnavailable
		}
		serial := parsed.SerialNumber.Uint64()
		if uint16(serial>>48) != trust.LogNumber {
			return nil, errMTCUnavailable
		}
		verified, err := v.distribution.FetchTrustedSubtree(ctx,
			serial&(1<<48-1))
		if err != nil {
			return nil, err
		}
		return verified.VerifyForLifecycle(der)
	default:
		return nil, errMTCUnavailable
	}
}
