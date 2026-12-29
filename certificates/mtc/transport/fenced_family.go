// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"net/http"
	"strconv"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/guard"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/mirror"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

func fencedLogPath(role string, number uint16, operation string) string {
	prefix := "/internal/mtc/v2/" + role
	if number != 0 {
		prefix += "/" + strconv.FormatUint(uint64(number), 10)
	}
	return prefix + "/" + operation
}

func (c GuardClient) fencedPath(operation string) string {
	return fencedLogPath("guard", c.LogNumber, operation)
}

func (c MirrorClient) fencedPath(operation string) string {
	return fencedLogPath("mirror", c.LogNumber, operation)
}

func familyLogNumber(r *http.Request) (uint16, error) {
	if r.URL.EscapedPath() != r.URL.Path {
		return 0, checkpoint.ErrInvalid
	}
	raw := r.PathValue("logNumber")
	number, err := strconv.ParseUint(raw, 10, 16)
	if err != nil || number == 0 || strconv.FormatUint(number, 10) != raw {
		return 0, checkpoint.ErrInvalid
	}
	return uint16(number), nil
}

// NewFencedGuardFamilyHandler selects an exact journal after shared mTLS
// admission. It preserves v2 effect identities and has no v1 fallback.
func NewFencedGuardFamilyHandler(family *guard.Family, roles RoleFingerprints, limits Limits) (http.Handler, error) {
	fenced, err := family.FencedProtocol()
	if err != nil {
		return nil, err
	}
	if !fenced || !roles.valid() {
		return nil, errInput
	}
	return newFencedGuardHandler(func(r *http.Request) (*guard.Store, error) {
		number, err := familyLogNumber(r)
		if err != nil {
			return nil, err
		}
		return family.Log(number)
	}, roles, limits, "/internal/mtc/v2/guard/{logNumber}")
}

type fencedMirrorService interface {
	State() (checkpoint.State, error)
	LatestSignature() (checkpoint.State, cosign.Signature, bool, error)
	VerifyPublicCandidate(checkpoint.Candidate) error
	ApplyFenced(effect.Claim, checkpoint.Candidate, []ledger.Record, []merkle.Hash, cosign.Signature) ([]byte, error)
	SignSubtreeFenced(effect.Claim, checkpoint.State, cosign.Signature, uint64, uint64, merkle.Hash, []merkle.Hash) ([]byte, error)
	LookupEffect([32]byte) (effect.Result, bool, error)
	PublicSnapshot() (effect.PublicSnapshot, bool, error)
	RefreshPublicCheckpoint(effect.PublicRefresh, effect.Claim, cosign.Signature) ([]byte, error)
}

// NewFencedMirrorFamilyHandler exposes the existing private checkpoint
// operations for exact family journals. All logs share the same mTLS role,
// request bounds and admission limit; selecting one creates no process/store.
func NewFencedMirrorFamilyHandler(family *mirror.Family, roles RoleFingerprints, limits Limits, public ...*PublicMirrorFamilyDistribution) (http.Handler, error) {
	fenced, err := family.FencedProtocol()
	if err != nil {
		return nil, err
	}
	if !fenced || !roles.valid() || len(public) > 1 || len(public) == 1 && (public[0] == nil || public[0].family != family) {
		return nil, errInput
	}
	var publication func(*http.Request) (fencedMirrorPublication, error)
	if len(public) == 1 {
		publication = func(r *http.Request) (fencedMirrorPublication, error) {
			number, err := familyLogNumber(r)
			if err != nil {
				return nil, err
			}
			return public[0].publication(number)
		}
	}
	return newFencedMirrorHandler(func(r *http.Request) (fencedMirrorService, error) {
		number, err := familyLogNumber(r)
		if err != nil {
			return nil, err
		}
		return family.Log(number)
	}, roles, limits, "/internal/mtc/v2/mirror/{logNumber}", publication)
}
