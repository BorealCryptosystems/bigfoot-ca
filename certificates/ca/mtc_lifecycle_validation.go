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
	"io"
	"net"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
)

type mtcLifecycleOptions struct {
	statePath        string
	anchorPath       string
	stateStore       *authoritydb.Config
	anchorStore      *authoritydb.Config
	stateDomainID    [32]byte
	anchorDomainID   [32]byte
	trustSource      mtcLifecycleTrustSource
	readCRL          func(int) ([]byte, error)
	lockTimeout      time.Duration
	authorityID      string
	client           transport.DistributionClient
	maxProofBytes    int64
	maxHeaderBytes   int64
	maxProofAge      time.Duration
	proofClockSkew   time.Duration
	maxReplayRecords int
}

type mtcLegacyLifecycleValidator struct {
	trust        certificate.Trust
	policy       *certificate.GenericTrust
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
	if (selected.StateStore == nil) != (selected.AnchorStore == nil) {
		return nil, errMTCServices
	}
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
	trustSource, err := loadMTCLifecycleTrustSource(selected)
	if err != nil {
		rpc.CloseIdleConnections()
		return nil, err
	}
	readCRL, err := loadMTCLifecycleCRLSource(selected)
	if err != nil {
		rpc.CloseIdleConnections()
		return nil, err
	}
	var stateStore, anchorStore *authoritydb.Config
	if selected.StateStore != nil {
		stateCopy := *selected.StateStore
		anchorCopy := *selected.AnchorStore
		stateStore = &stateCopy
		anchorStore = &anchorCopy
	}
	return &mtcLifecycleOptions{
		statePath: selected.StatePath, anchorPath: selected.AnchorPath,
		stateStore: stateStore, anchorStore: anchorStore,
		trustSource: trustSource,
		readCRL:     readCRL,
		lockTimeout: source.TransportTimeout.Duration,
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

func openMTCLifecycleState(options mtcLifecycleOptions,
	identity string, excludedTargets ...[]byte,
) (*truststate.Store, error) {
	if options.stateStore == nil {
		return truststate.Open(options.statePath, options.anchorPath,
			identity, options.client.MaxPolicyBytes)
	}
	if options.anchorStore == nil {
		return nil, errMTCServices
	}
	table, valueBytes, err := truststate.ValueRequirement(
		options.client.MaxPolicyBytes)
	if err != nil {
		return nil, err
	}
	stateDB, err := authoritydb.OpenForRole(options.stateStore)
	if err != nil {
		return nil, err
	}
	anchorDB, err := authoritydb.OpenForRole(options.anchorStore)
	if err != nil {
		return nil, errors.Join(err, stateDB.Shutdown())
	}
	closeOnError := func(source error) (*truststate.Store, error) {
		return nil, errors.Join(source, anchorDB.Shutdown(),
			stateDB.Shutdown())
	}
	if !isSQLAuthorityStore(options.stateStore) {
		if options.statePath != "" || options.anchorPath != "" ||
			len(excludedTargets) != 0 {
			return closeOnError(errMTCServices)
		}
		var empty [2]bool
		for index, store := range []*authoritydb.DB{stateDB, anchorDB} {
			inspector, ok := store.DB.(interface {
				HasNoTablesOrKeys() (bool, error)
				HasOnlyTable([]byte) (bool, error)
			})
			if !ok {
				return closeOnError(errMTCServices)
			}
			empty[index], err = inspector.HasNoTablesOrKeys()
			if err != nil {
				return closeOnError(err)
			}
			if !empty[index] {
				onlyTrust, inventoryErr := inspector.HasOnlyTable(table)
				if inventoryErr != nil || !onlyTrust {
					return closeOnError(errors.Join(inventoryErr, errMTCServices))
				}
			}
		}
		if empty[0] != empty[1] {
			return closeOnError(errors.New("MTC lifecycle local domains have different initialization states"))
		}
		if empty[0] {
			for _, store := range []*authoritydb.DB{stateDB, anchorDB} {
				if err := store.CreateTable(table); err != nil {
					return closeOnError(err)
				}
			}
		}
		state, err := truststate.OpenOwnedWithDatabases(stateDB,
			anchorDB, identity, options.client.MaxPolicyBytes)
		if err != nil {
			return closeOnError(err)
		}
		return state, nil
	}
	stateTarget, err := stateDB.SQLMigrationTargetIdentity(context.Background())
	if err != nil || len(stateTarget) == 0 || len(stateTarget) > 4096 {
		return closeOnError(errors.New("MTC lifecycle state target is unavailable"))
	}
	anchorTarget, err := anchorDB.SQLMigrationTargetIdentity(context.Background())
	if err != nil || len(anchorTarget) == 0 || len(anchorTarget) > 4096 ||
		bytes.Equal(stateTarget, anchorTarget) {
		return closeOnError(errors.New("MTC lifecycle anchor is not independent"))
	}
	for _, excluded := range excludedTargets {
		if len(excluded) == 0 || len(excluded) > 4096 ||
			bytes.Equal(stateTarget, excluded) ||
			bytes.Equal(anchorTarget, excluded) {
			return closeOnError(errors.New("MTC lifecycle target overlaps another CA store"))
		}
	}
	for index, store := range []*authoritydb.DB{stateDB, anchorDB} {
		inspector, ok := store.DB.(interface {
			TableExists([]byte) (bool, error)
		})
		if !ok {
			return closeOnError(errMTCServices)
		}
		authorityPresent, inspectErr := inspector.TableExists(
			authorityRoleTable)
		if inspectErr != nil || authorityPresent {
			return closeOnError(errors.Join(errMTCServices, inspectErr))
		}
		markerPresent, inspectErr := inspector.TableExists(emptySQLInitTable)
		if inspectErr != nil || !markerPresent {
			return closeOnError(errors.New("MTC lifecycle SQL initialization marker table is unavailable"))
		}
		domainID, inspectErr := readMTCSQLDomainID(store)
		expected := options.stateDomainID
		if index == 1 {
			expected = options.anchorDomainID
		}
		if inspectErr != nil || domainID != expected {
			return closeOnError(errors.New("MTC lifecycle SQL domain differs from authority role"))
		}
		if err := store.EnsureClassicSQLValueCapacity(table,
			valueBytes, false); err != nil {
			return closeOnError(err)
		}
		if err := store.VerifyACMESQLTransportCapacity(valueBytes); err != nil {
			return closeOnError(err)
		}
	}
	state, err := truststate.OpenOwnedWithDatabases(stateDB, anchorDB,
		identity, options.client.MaxPolicyBytes)
	if err != nil {
		return closeOnError(err)
	}
	return state, nil
}

func openMTCLifecycleValidator(ctx context.Context, trust certificate.Trust,
	options mtcLifecycleOptions, excludedTargets ...[]byte,
) (mtcLifecycleValidator, io.Closer, error) {
	switch selected := options.trustSource.(type) {
	case mtcLifecycleGeneration:
		return openMTCGenerationLifecycleValidator(ctx, trust, options, selected.pin, excludedTargets...)
	case mtcLifecycleFilePolicy:
		return openMTCGenericLifecycleValidator(trust, options, excludedTargets...)
	case mtcLifecycleDerivedPolicy:
	default:
		return nil, nil, errMTCServices
	}
	expected := options.trustSource.(mtcLifecycleDerivedPolicy).digest
	trust.Now = time.Now().UTC()
	identity, err := certificate.TrustStateIdentity(trust)
	if err != nil {
		return nil, nil, err
	}
	policy, err := transport.EncodeTrustPolicy(trust, nil)
	if err != nil || sha256.Sum256(policy) != expected {
		return nil, nil, errors.New("MTC lifecycle trust policy differs from pinned digest")
	}
	state, err := openMTCLifecycleState(options, identity,
		excludedTargets...)
	if err != nil {
		return nil, nil, err
	}
	validator := transport.ValidateTrustPolicyForIdentity(identity,
		options.client.MaxPolicyBytes)
	snapshot, err := state.Snapshot()
	if err != nil {
		if err = state.Bootstrap(1, expected, policy,
			validator); err != nil {
			_ = state.Close()
			return nil, nil, err
		}
	} else if snapshot.Version != 1 || snapshot.Digest != expected ||
		!bytes.Equal(snapshot.Payload, policy) {
		_ = state.Close()
		return nil, nil, errors.New("MTC lifecycle trust state differs from CA configuration")
	}
	options.client.State = state
	return &mtcLegacyLifecycleValidator{
		trust: trust, distribution: options.client, options: options,
	}, state, nil
}

// VerifyPrevious validates the exact presented MTC representation. Expiry of
// the old leaf alone is left to the ACME provisioner; all Merkle and chain
// checks remain mandatory. The caller also checks revocation and possession.
func (v *mtcLegacyLifecycleValidator) VerifyPrevious(ctx context.Context,
	der []byte,
) (*x509.Certificate, error) {
	if v == nil || ctx == nil || ctx.Err() != nil || len(der) == 0 {
		return nil, errMTCUnavailable
	}
	if v.policy != nil {
		return v.verifyGenericPrevious(ctx, der)
	}
	trust := v.trust
	trust.Now = time.Now().UTC()
	if _, err := certificate.ParseRepresentation(der, trust.Limits); err != nil {
		return nil, err
	}
	if verified, err := certificate.VerifyStandaloneForLifecycle(der, trust); err == nil {
		return verified, nil
	}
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
}
