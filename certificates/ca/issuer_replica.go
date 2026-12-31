// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api/render"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/google/uuid"
)

func openIssuerGuard(store *registry.Store, doc IssuerServiceFile) (*registry.Guard, error) {
	wait := time.Duration(doc.AdmissionWaitSeconds) * time.Second
	if doc.RegistryDatabase != nil {
		return registry.NewSharedGuard([]*registry.Store{store}, wait, int(doc.AdmissionCapacity), doc.ReplicaID)
	}
	if doc.ReplicaID != uuid.Nil {
		return nil, ErrIssuerServiceFile
	}
	return registry.NewGuard([]*registry.Store{store}, wait, int(doc.AdmissionCapacity))
}

// ConfirmInitialIssuerReplica checks the independently approved local inputs
// and provider, then records readiness in NoSQL. The stable replica ID comes
// only from the operator manifest. This does not activate or publish anything.
func ConfirmInitialIssuerReplica(ctx context.Context, cfg *config.Config, filename string, candidate registry.Digest) (err error) {
	if candidate == (registry.Digest{}) {
		return registry.ErrInvalid
	}
	b, err := openIssuerBootstrap(ctx, cfg, filename, candidate)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, b.close()) }()
	if b.document.Service.RegistryDatabase == nil {
		return ErrIssuerServiceFile
	}
	b.permit.Action = authority.InspectRevision
	return b.owned.service.Runtime().Validate(ctx, b.permit, b.candidate)
}

// Observe before dispatch, including a request addressed directly to a
// lagging replica. This is only convergence, never an authorization check:
// the ordinary transactional controls still run at each durable decision.
// No request field supplies an approval, provider or candidate to adoption.
func (s *IssuerService) synchronizeRequests(acme bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if err := s.runtime.Synchronize(r.Context()); err != nil {
				w.Header().Set("Cache-Control", "no-store")
				if !acme && r.Method == http.MethodGet && r.URL.Path == "/admin/issuer-revisions/current" {
					// A concurrent local adoption can be in progress after the
					// durable revision changed. Never serve the previous snapshot.
					code := http.StatusServiceUnavailable
					if errors.Is(err, registry.ErrConflict) {
						code = http.StatusConflict
					}
					render.JSONStatus(w, r, map[string]any{"status": code, "message": http.StatusText(code)}, code)
				} else if acme {
					w.Header().Set("Content-Type", "application/problem+json")
					w.WriteHeader(http.StatusServiceUnavailable)
					_, _ = w.Write([]byte(`{"type":"urn:ietf:params:acme:error:serverInternal","status":503,"detail":"issuer revision unavailable"}`))
				} else {
					http.Error(w, "issuer revision unavailable", http.StatusServiceUnavailable)
				}
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
