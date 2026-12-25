// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"context"
	"net/http"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

// LocalCRLReader dispatches only to the selected local distribution handler.
// It does not open connections, follow redirects or claim remote reachability.
// The caller checks that the declared listeners cover these exact locations.
func LocalCRLReader(x *authority.ScopedLists, locations []string) (authority.ReadList, error) {
	if x == nil || len(locations) > registry.MaxPlanIssuers*16 {
		return nil, registry.ErrInvalid
	}
	allowed := make(map[string]bool, len(locations))
	for _, raw := range locations {
		if len(raw) == 0 || len(raw) > 2048 || allowed[raw] {
			return nil, registry.ErrInvalid
		}
		allowed[raw] = true
	}
	return func(ctx context.Context, raw string) ([]byte, error) {
		if ctx == nil || len(raw) > 2048 || !allowed[raw] {
			return nil, registry.ErrInvalid
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		out := &listReadback{header: make(http.Header)}
		serveList(out, x, raw, "")
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return out.result()
	}, nil
}

// A CRL response consists of a single bounded DER write. Discard all other
// status codes, representations, ambiguous responses and partial writes.
type listReadback struct {
	header http.Header
	status int
	der    []byte
	failed bool
}

func (w *listReadback) Header() http.Header { return w.header }

func (w *listReadback) WriteHeader(code int) {
	if w.status != 0 || code != http.StatusOK {
		w.failed = true
	}
	w.status = code
}

func (w *listReadback) Write(data []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	if w.failed || w.der != nil || len(data) == 0 || len(data) > composite.MaxCompositeCRLDERBytes {
		w.failed = true
		return 0, registry.ErrInvalid
	}
	w.der = bytes.Clone(data)
	return len(data), nil
}

func (w *listReadback) result() ([]byte, error) {
	if w.failed || w.status != http.StatusOK || w.der == nil || len(w.header.Values("Content-Type")) != 1 ||
		w.header.Get("Content-Type") != "application/pkix-crl" || len(w.header.Values("Location")) != 0 {
		return nil, registry.ErrUncertain
	}
	return w.der, nil
}
