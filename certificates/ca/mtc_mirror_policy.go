// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"reflect"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
)

// Inspect the separately pinned lifecycle policy before changing the role.
// Applying its authenticated version remains the existing startup operation.
// This does not reset, translate or overwrite the durable relying-party state.
func checkMTCMirrorLifecycle(ctx context.Context, previous, next *config.Config, role authorityRoleRecord) (err error) {
	old, selected := previous.MTC.Lifecycle, next.MTC.Lifecycle
	if old == nil && selected == nil {
		return nil
	}
	if old == nil || selected == nil || old.TrustMode != selected.TrustMode ||
		old.StatePath != selected.StatePath || old.AnchorPath != selected.AnchorPath ||
		!reflect.DeepEqual(old.StateStore, selected.StateStore) ||
		!reflect.DeepEqual(old.AnchorStore, selected.AnchorStore) || old.MaxPolicyBytes != selected.MaxPolicyBytes {
		return errors.New("MTC mirror change requires the existing generic lifecycle policy and unchanged trust stores")
	}
	if selected.TrustMode == "generation" {
		return checkMTCMirrorGeneration(ctx, previous, next, role)
	}
	if old.PolicyFile == "" || selected.PolicyFile == "" {
		return errors.New("MTC mirror change requires an explicit lifecycle trust source")
	}
	data, err := readMTCFile(selected.PolicyFile, selected.MaxPolicyBytes)
	digest := sha256.Sum256(data)
	if err != nil || !bytes.Equal(digest[:], selected.PolicyDigest) {
		return errors.New("MTC replacement mirror lifecycle policy differs from its independent pin")
	}
	document, policy, err := transport.DecodeGenericTrustPolicyV1(data, time.Now(), selected.MaxPolicyBytes)
	if err != nil || document.AuthorityID != role.AuthorityID || document.Distribution != "c2sp-private" {
		return errors.New("MTC replacement mirror lifecycle policy is invalid")
	}
	trust, err := policy.CheckpointTrust(next.MTC.MirrorID)
	if err != nil || !bytes.Equal(trust.CAID, next.MTC.CAID) || trust.LogNumber != role.LogNumber ||
		!bytes.Equal(trust.CAPublic.Bytes(), next.MTC.CAPublic) || !bytes.Equal(trust.MirrorPublic.Bytes(), next.MTC.MirrorPublic) {
		return errors.New("MTC lifecycle policy does not authorize the replacement mirror for this CA and log")
	}
	identity, err := certificate.GenericTrustStateIdentity(policy)
	if err != nil {
		return err
	}
	options := mtcLifecycleOptions{
		statePath:   selected.StatePath,
		anchorPath:  selected.AnchorPath,
		stateStore:  selected.StateStore,
		anchorStore: selected.AnchorStore,
		client:      transport.DistributionClient{MaxPolicyBytes: selected.MaxPolicyBytes},
	}
	copy(options.stateDomainID[:], role.LifecycleStateDomainID)
	copy(options.anchorDomainID[:], role.LifecycleAnchorDomainID)
	state, err := openMTCLifecycleState(options, identity)
	if err != nil {
		return errors.New("MTC mirror change lifecycle state is unavailable or uses another trust identity")
	}
	defer func() { err = errors.Join(err, state.Close()) }()
	current, err := state.Snapshot()
	if err != nil || !bytes.Equal(current.Digest[:], old.PolicyDigest) ||
		document.PolicyVersion < current.Version || document.PolicyVersion == current.Version && digest != current.Digest {
		return errors.New("MTC mirror change lifecycle policy is not an authenticated continuation of its durable version")
	}
	return nil
}
