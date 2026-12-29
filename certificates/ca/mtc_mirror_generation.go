// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"errors"
	"reflect"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

// The operator installs the approved generation before changing the operational
// mirror. This inspection reads that generation; it cannot install, repair or
// restore an older policy. Callers already require stopped writers.
func checkMTCMirrorGeneration(ctx context.Context, previous, next *config.Config, role authorityRoleRecord) (resultErr error) {
	old, err := loadMTCLifecycleTrustSource(previous.MTC.Lifecycle)
	if err != nil {
		return err
	}
	selected, err := loadMTCLifecycleTrustSource(next.MTC.Lifecycle)
	if err != nil {
		return err
	}
	oldGeneration, oldOK := old.(mtcLifecycleGeneration)
	generation, ok := selected.(mtcLifecycleGeneration)
	if !oldOK || !ok || !reflect.DeepEqual(oldGeneration.pin, generation.pin) || generation.pin.AuthorityID != role.AuthorityID {
		return errors.New("MTC mirror change requires the same independently pinned CA instance")
	}
	caKey, err := mldsa.NewPublicKey(mldsa.MLDSA44(), next.MTC.CAPublic)
	if err != nil {
		return err
	}
	mirrorKey, err := mldsa.NewPublicKey(mldsa.MLDSA44(), next.MTC.MirrorPublic)
	if err != nil {
		return err
	}
	if next.MTC.TransportTimeout == nil || next.MTC.TransportTimeout.Duration <= 0 {
		return errMTCServices
	}
	lifecycle := next.MTC.Lifecycle
	options := mtcLifecycleOptions{
		statePath: lifecycle.StatePath, anchorPath: lifecycle.AnchorPath,
		stateStore: lifecycle.StateStore, anchorStore: lifecycle.AnchorStore,
		lockTimeout: next.MTC.TransportTimeout.Duration,
		client:      transport.DistributionClient{MaxPolicyBytes: lifecycle.MaxPolicyBytes},
	}
	copy(options.stateDomainID[:], role.LifecycleStateDomainID)
	copy(options.anchorDomainID[:], role.LifecycleAnchorDomainID)
	store, owner, err := openMTCGenerationStores(ctx, options, generation.pin, true)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, owner.Close()) }()
	snapshot, err := store.ReadGeneration(ctx, time.Now().UTC())
	if err != nil {
		return err
	}
	return checkMTCGenerationOperationalPolicy(snapshot.Document, certificate.Trust{
		CAID: next.MTC.CAID, CAPublic: caKey, LogNumber: role.LogNumber,
		MirrorID: next.MTC.MirrorID, MirrorPublic: mirrorKey,
	}, role.AuthorityID, time.Now().UTC())
}
