// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"crypto/sha256"
	"testing"

	"github.com/google/uuid"
)

func guardIssuer(t *testing.T, s *Store, f fixture) issuer {
	t.Helper()
	e := ca(t, "issuer", f.key, nil, 1)
	pin := sha256.Sum256(e.cert.Raw)
	must(t, s.PinAnchor(e.cert.Raw, pin, clock()))
	var err error
	e.path, err = s.RegisterPath(uuid.New(), f.c.Site.KeyPlan, pin, nil, clock())
	must(t, err)
	return e
}
