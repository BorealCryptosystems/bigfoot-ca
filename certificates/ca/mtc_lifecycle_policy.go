// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
)

func openMTCGenericLifecycleValidator(current certificate.Trust,
	options mtcLifecycleOptions, excludedTargets ...[]byte,
) (*mtcLegacyLifecycleValidator, *truststate.Store, error) {
	source, ok := options.trustSource.(mtcLifecycleFilePolicy)
	if !ok || options.authorityID == "" || sha256.Sum256(source.payload) != source.digest {
		return nil, nil, errors.New("MTC lifecycle policy is not bound to this authority")
	}
	document, policy, err := transport.DecodeGenericTrustPolicyV1(source.payload,
		time.Now().UTC(), options.client.MaxPolicyBytes)
	if err != nil || document.AuthorityID != options.authorityID || document.Distribution != "c2sp-private" {
		return nil, nil, errors.New("MTC lifecycle generic policy is invalid or selects another authority")
	}
	selected, err := policy.CheckpointTrust(current.MirrorID)
	if err != nil || !bytes.Equal(selected.CAID, current.CAID) ||
		selected.LogNumber != current.LogNumber || selected.Mode != current.Mode ||
		selected.Revocation != current.Revocation || current.CAPublic == nil || current.MirrorPublic == nil ||
		!bytes.Equal(selected.CAPublic.Bytes(), current.CAPublic.Bytes()) ||
		!bytes.Equal(selected.MirrorPublic.Bytes(), current.MirrorPublic.Bytes()) {
		return nil, nil, errors.New("MTC lifecycle policy does not authorize this CA, log and active mirror")
	}
	identity, err := certificate.GenericTrustStateIdentity(policy)
	if err != nil {
		return nil, nil, err
	}
	state, err := openMTCLifecycleState(options, identity, excludedTargets...)
	if err != nil {
		return nil, nil, err
	}
	validate := transport.ValidateGenericTrustPolicyForIdentity(identity,
		document.PolicyVersion, options.client.MaxPolicyBytes)
	previous, err := state.Snapshot()
	if err != nil {
		// Bootstrap refuses an existing or partially written state. No repair
		// or conversion from a different trust identity is attempted here.
		err = state.Bootstrap(document.PolicyVersion, source.digest, source.payload, validate)
	} else if previous.Version != document.PolicyVersion || previous.Digest != source.digest {
		// The operator supplied both these bytes and their independently
		// pinned digest in the static configuration. The existing store
		// rejects old versions and same-version substitutions.
		err = state.ApplyAuthenticated(document.PolicyVersion, source.payload, validate)
	}
	if err != nil {
		return nil, nil, errors.Join(err, state.Close())
	}
	options.client.State = state
	return &mtcLegacyLifecycleValidator{
		trust:        current,
		policy:       &policy,
		distribution: options.client,
		options:      options,
	}, state, nil
}

func (v *mtcLegacyLifecycleValidator) genericLifecyclePolicyCurrent() bool {
	if v == nil || v.policy == nil || v.distribution.State == nil {
		return false
	}
	source, ok := v.options.trustSource.(mtcLifecycleFilePolicy)
	if !ok {
		return false
	}
	value, err := v.distribution.State.Snapshot()
	return err == nil && value.Version == v.policy.PolicyVersion &&
		value.Digest == source.digest && time.Now().Before(v.policy.ExpiresAt)
}

func (v *mtcLegacyLifecycleValidator) verifyGenericPrevious(ctx context.Context, der []byte) (*x509.Certificate, error) {
	if !v.genericLifecyclePolicyCurrent() {
		return nil, errMTCUnavailable
	}
	policy := *v.policy
	policy.Certificate.Now = time.Now().UTC()
	if _, err := certificate.ParseRepresentation(der, policy.Certificate.Limits); err != nil {
		return nil, err
	}
	if verified, err := certificate.VerifyStandaloneForLifecycleWithPolicy(der, policy); err == nil {
		if ctx.Err() != nil || !v.genericLifecyclePolicyCurrent() {
			return nil, errors.Join(errMTCUnavailable, ctx.Err())
		}
		return verified, nil
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil || parsed.SerialNumber == nil || parsed.SerialNumber.Sign() < 0 ||
		parsed.SerialNumber.BitLen() > 64 || uint16(parsed.SerialNumber.Uint64()>>48) != v.trust.LogNumber {
		return nil, errMTCUnavailable
	}
	verified, err := v.distribution.FetchTrustedSubtreeWithPolicy(ctx,
		parsed.SerialNumber.Uint64()&(1<<48-1), v.trust.MirrorID)
	if err != nil {
		return nil, err
	}
	result, err := verified.VerifyForLifecycle(der)
	if err != nil {
		return nil, err
	}
	if ctx.Err() != nil || !v.genericLifecyclePolicyCurrent() {
		return nil, errors.Join(errMTCUnavailable, ctx.Err())
	}
	return result, nil
}
