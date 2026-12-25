// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"crypto/sha256"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
)

func TestActivationPublicationOwners(t *testing.T) {
	ref := sha256.Sum256([]byte("shared historical scope"))
	first := registry.IssuerSpec{Path: registry.Path{Generation: uuid.New()}, CRLScope: ref, State: decision.RevocationOnly}
	second := registry.IssuerSpec{Path: registry.Path{Generation: uuid.New()}, CRLScope: ref, State: decision.RevocationOnly, ContinuityFrom: first.Path.Generation}
	last := registry.IssuerSpec{Path: registry.Path{Generation: uuid.New()}, CRLScope: ref, State: decision.Active, ContinuityFrom: second.Path.Generation}
	resolve := func(v ...registry.IssuerSpec) (map[registry.Digest]registry.IssuerSpec, error) {
		return publicationOwners(registry.RevisionSpec{Issuers: v})
	}
	for _, order := range [][]registry.IssuerSpec{{first, last, second}, {last, first, second}, {second, last, first}} {
		owners, err := resolve(order...)
		require.NoError(t, err)
		require.Len(t, owners, 1)
		require.Equal(t, last, owners[ref])
	}
	fork := last
	fork.Path.Generation = uuid.New()
	_, err := resolve(first, second, last, fork)
	require.ErrorIs(t, err, registry.ErrConflict)
	first.ContinuityFrom = second.Path.Generation
	_, err = resolve(first, second)
	require.ErrorIs(t, err, registry.ErrConflict)
	first.ContinuityFrom = uuid.Nil
	first.State = decision.Active
	_, err = resolve(first, second, last)
	require.ErrorIs(t, err, registry.ErrConflict)
}
