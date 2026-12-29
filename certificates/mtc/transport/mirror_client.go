// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"context"
	"net/http"
	"strconv"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/mirror"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

type MirrorClient struct {
	// Zero selects the single-log protocol; a nonzero number selects the
	// exact configured family log, never an implicit current-log fallback.
	LogNumber uint16
	RPC       *Client
	Origin    string
	PublicKey *mldsa.PublicKey
}

func mirrorStatus(status int, err error) error {
	if err == nil {
		return nil
	}
	switch status {
	case http.StatusConflict:
		return mirror.ErrReplica
	case http.StatusInsufficientStorage:
		return ledger.ErrLimit
	case http.StatusBadRequest:
		return checkpoint.ErrInvalid
	default:
		return ErrRemote
	}
}

func (c MirrorClient) State(ctx context.Context) (checkpoint.State, error) {
	var response stateResponse
	status, err := c.RPC.call(ctx, http.MethodGet,
		c.path("state"), nil, &response)
	if err != nil {
		return checkpoint.State{}, mirrorStatus(status, err)
	}
	if response.Version != rpcVersion || response.State.Origin != c.Origin ||
		response.State.Validate() != nil {
		return checkpoint.State{}, ErrRemote
	}
	return response.State, nil
}

func (c MirrorClient) LatestSignature(ctx context.Context) (
	checkpoint.State, cosign.Signature, bool, error,
) {
	var response signatureResponse
	status, err := c.RPC.call(ctx, http.MethodGet,
		c.path("latest"), nil, &response)
	if err != nil {
		return checkpoint.State{}, cosign.Signature{}, false, mirrorStatus(status, err)
	}
	if response.Version != rpcVersion || response.State.Origin != c.Origin ||
		response.State.Validate() != nil {
		return checkpoint.State{}, cosign.Signature{}, false, ErrRemote
	}
	if response.Found && cosign.Verify(c.PublicKey, response.Signature, c.Origin,
		0, response.State.Size, response.State.Root) != nil {
		return checkpoint.State{}, cosign.Signature{}, false, ErrRemote
	}
	return response.State, response.Signature, response.Found, nil
}

func (c MirrorClient) Apply(ctx context.Context, candidate checkpoint.Candidate,
	records []ledger.Record, proof []merkle.Hash, caSignature cosign.Signature,
) (cosign.Signature, error) {
	var response signatureResponse
	status, err := c.RPC.call(ctx, http.MethodPost,
		c.path("apply"),
		applyRequest{
			Version: rpcVersion, Candidate: candidate,
			Records: records, Proof: proof, CASignature: caSignature,
		}, &response)
	if err != nil {
		return cosign.Signature{}, mirrorStatus(status, err)
	}
	if response.Version != rpcVersion || !response.Found ||
		response.State != candidate.State ||
		cosign.Verify(c.PublicKey, response.Signature, c.Origin,
			0, candidate.Size, candidate.Root) != nil {
		return cosign.Signature{}, ErrRemote
	}
	return response.Signature, nil
}

// SignSubtree asks the independently authenticated mirror to sign one
// published subtree. The reply is verified locally before it reaches the
// issuer; the RPC uses the same pinned mTLS destination and mirror role.
func (c MirrorClient) SignSubtree(ctx context.Context, reference checkpoint.State,
	referenceSignature cosign.Signature, start, end uint64, hash merkle.Hash,
	proof []merkle.Hash,
) (cosign.Signature, error) {
	if reference.Origin != c.Origin || reference.Validate() != nil ||
		!merkle.ValidSubtree(start, end) || start == end ||
		cosign.Verify(c.PublicKey, referenceSignature, c.Origin,
			0, reference.Size, reference.Root) != nil {
		return cosign.Signature{}, checkpoint.ErrInvalid
	}
	var response signatureResponse
	status, err := c.RPC.call(ctx, http.MethodPost,
		c.path("subtree"), subtreeRequest{
			Version: rpcVersion, Reference: reference,
			ReferenceSignature: referenceSignature,
			Start:              start, End: end, Hash: hash, Proof: proof,
		}, &response)
	if err != nil {
		return cosign.Signature{}, mirrorStatus(status, err)
	}
	if response.Version != rpcVersion || !response.Found ||
		response.State != reference ||
		cosign.Verify(c.PublicKey, response.Signature, c.Origin,
			start, end, hash) != nil {
		return cosign.Signature{}, ErrRemote
	}
	return response.Signature, nil
}

func (c MirrorClient) path(operation string) string {
	prefix := "/internal/mtc/mirror/"
	if c.LogNumber != 0 {
		prefix += strconv.FormatUint(uint64(c.LogNumber), 10) + "/"
	}
	return prefix + operation
}
