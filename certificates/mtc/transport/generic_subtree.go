// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"bytes"
	"context"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
)

type subtreePolicyBinding struct {
	identity string
	snapshot truststate.Snapshot
	expires  time.Time
}

// FetchTrustedSubtreeWithPolicy reads the same pinned C2SP resources as
// FetchTrustedSubtree, using a versioned generic trust policy. mirrorID selects
// an already trusted signer, not a new trust input. The selected CA and mirror
// must satisfy every required signer and the policy quorum; policies requiring
// additional signatures are refused rather than reduced to two signatures.
//
// The policy store is bound to the CA and log independently of mirror changes.
// Its existing checkpoint is retained and checked for consistency. The returned
// handle expires with the policy and becomes unusable after any policy update.
// This performs no append, issuance, trust update or automatic mirror fallback.
// The policy must explicitly select the c2sp-private distribution mode.
func (client DistributionClient) FetchTrustedSubtreeWithPolicy(ctx context.Context,
	index uint64, mirrorID []byte,
) (VerifiedSubtree, error) {
	if ctx == nil || len(mirrorID) == 0 {
		return VerifiedSubtree{}, errInput
	}
	if err := ctx.Err(); err != nil {
		return VerifiedSubtree{}, err
	}
	verified, err := OpenGenericTrust(client.State, client.MaxPolicyBytes)
	if err != nil {
		return VerifiedSubtree{}, err
	}
	if verified.distribution != "c2sp-private" {
		return VerifiedSubtree{}, errInput
	}
	trust, err := genericSubtreeTrust(verified.trust, mirrorID)
	if err != nil {
		return VerifiedSubtree{}, err
	}
	identity, err := certificate.GenericTrustStateIdentity(verified.trust)
	if err != nil {
		return VerifiedSubtree{}, errInput
	}
	if client.LogNumber == 0 || client.LogNumber != trust.LogNumber ||
		client.MaxCheckpointBytes <= 0 || !verified.current() {
		return VerifiedSubtree{}, errInput
	}
	binding := &subtreePolicyBinding{
		identity: identity,
		snapshot: verified.snapshot,
		expires:  verified.trust.ExpiresAt,
	}
	tree, landmarkNumber, err := client.fetchTrustedSubtreeBound(ctx,
		trust, index, binding)
	if err != nil {
		return VerifiedSubtree{}, err
	}
	result := VerifiedSubtree{
		state:          client.State,
		version:        verified.snapshot.Version,
		digest:         verified.snapshot.Digest,
		policyExpiry:   verified.trust.ExpiresAt.Unix(),
		trust:          trust,
		tree:           tree,
		landmarkNumber: landmarkNumber,
	}
	if !result.matchesCurrentState() {
		return VerifiedSubtree{}, ErrRemote
	}
	return result, nil
}

func genericSubtreeTrust(policy certificate.GenericTrust, mirrorID []byte) (certificate.Trust, error) {
	policy.Certificate.Now = time.Now().UTC()
	if policy.Validate() != nil || policy.MinimumValid > 2 ||
		bytes.Equal(mirrorID, policy.Certificate.CAID) {
		return certificate.Trust{}, errInput
	}
	trust := policy.Certificate
	for _, signer := range policy.Cosigners {
		selected := bytes.Equal(signer.ID, mirrorID)
		isCA := bytes.Equal(signer.ID, trust.CAID)
		if signer.Required && !selected && !isCA {
			return certificate.Trust{}, errInput
		}
		if selected {
			trust.MirrorID = bytes.Clone(signer.ID)
			trust.MirrorPublic = signer.Public
		}
	}
	if trust.Validate() != nil {
		return certificate.Trust{}, errInput
	}
	return trust, nil
}
