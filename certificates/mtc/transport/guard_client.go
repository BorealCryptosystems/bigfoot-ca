// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"context"
	"net/http"
	"strconv"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/guard"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

type GuardClient struct {
	RPC *Client
	// LogNumber is zero for the configured single-log endpoint. A positive
	// number binds every operation, including observation, to that family log.
	LogNumber uint16
}

func (c GuardClient) path(operation string) string {
	prefix := "/internal/mtc/guard"
	if c.LogNumber != 0 {
		prefix += "/" + strconv.FormatUint(uint64(c.LogNumber), 10)
	}
	return prefix + "/" + operation
}

func guardStatus(status int, err error) error {
	if err == nil {
		return nil
	}
	switch status {
	case http.StatusConflict:
		return guard.ErrConflict
	case http.StatusInsufficientStorage:
		return guard.ErrCapacity
	case http.StatusBadRequest:
		return checkpoint.ErrInvalid
	default:
		return ErrRemote
	}
}

func (c GuardClient) Reserve(ctx context.Context, id [32]byte,
	candidate checkpoint.Candidate, proof []merkle.Hash,
) (guard.Reservation, error) {
	var response reservationResponse
	status, err := c.RPC.call(ctx, http.MethodPost,
		c.path("reserve"),
		reserveRequest{Version: rpcVersion, ID: id, Candidate: candidate, Proof: proof},
		&response)
	if err != nil {
		return guard.Reservation{}, guardStatus(status, err)
	}
	if response.Version != rpcVersion || !response.Found ||
		response.Reservation.ID != id || response.Reservation.Candidate != candidate {
		return guard.Reservation{}, ErrRemote
	}
	return response.Reservation, nil
}

func (c GuardClient) Lookup(ctx context.Context, id [32]byte) (guard.Reservation, bool, error) {
	var response reservationResponse
	status, err := c.RPC.call(ctx, http.MethodPost,
		c.path("lookup"), idRequest{Version: rpcVersion, ID: id}, &response)
	if err != nil {
		return guard.Reservation{}, false, guardStatus(status, err)
	}
	if response.Version != rpcVersion || response.Found && response.Reservation.ID != id {
		return guard.Reservation{}, false, ErrRemote
	}
	return response.Reservation, response.Found, nil
}

func (c GuardClient) Latest(ctx context.Context) (guard.Reservation, bool, error) {
	var response reservationResponse
	status, err := c.RPC.call(ctx, http.MethodGet,
		c.path("latest"), nil, &response)
	if err != nil {
		return guard.Reservation{}, false, guardStatus(status, err)
	}
	if response.Version != rpcVersion {
		return guard.Reservation{}, false, ErrRemote
	}
	return response.Reservation, response.Found, nil
}

func (c GuardClient) Confirm(ctx context.Context, id [32]byte) error {
	var response struct{ Version int }
	status, err := c.RPC.call(ctx, http.MethodPost,
		c.path("confirm"), idRequest{Version: rpcVersion, ID: id}, &response)
	if err != nil {
		return guardStatus(status, err)
	}
	if response.Version != rpcVersion {
		return ErrRemote
	}
	return nil
}
