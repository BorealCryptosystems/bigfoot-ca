// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"errors"
	"net/http"
	"sync"
)

// listenerRequestGate keeps API, ACME and cleartext SCEP admission on the same
// side of a configuration replacement. It counts requests, not connections, so another
// request on a persistent connection must pass the gate again. GET /livez is
// answered here without entering the authority handler or waiting on the gate.
type listenerRequestGate struct {
	mu       sync.Mutex
	active   int
	blocked  bool
	terminal bool
	idle     chan struct{}
}

func newListenerRequestGate() *listenerRequestGate {
	return &listenerRequestGate{}
}

func (g *listenerRequestGate) wrap(next http.Handler, acme, strictClientAuth bool) http.Handler {
	return g.wrapWithLiveness(next, acme, strictClientAuth, true)
}

// wrapWithoutLiveness gates the cleartext CRL/SCEP surface during reload,
// without making the HTTPS-only liveness endpoint available over HTTP.
func (g *listenerRequestGate) wrapWithoutLiveness(next http.Handler) http.Handler {
	return g.wrapWithLiveness(next, false, false, false)
}

func (g *listenerRequestGate) wrapWithLiveness(next http.Handler,
	acme, strictClientAuth, liveness bool,
) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if liveness && r.Method == http.MethodGet && r.URL.String() == "/livez" {
			if strictClientAuth && !currentVerifiedTLSClient(r) {
				http.Error(w, "client certificate refused", http.StatusForbidden)
				return
			}
			writeListenerLiveness(w)
			return
		}
		g.mu.Lock()
		if g.blocked {
			g.mu.Unlock()
			writeListenerReloadUnavailable(w, acme)
			return
		}
		g.active++
		g.mu.Unlock()
		defer g.finish()
		next.ServeHTTP(w, r)
	})
}

func writeListenerLiveness(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok\n"))
}

func (g *listenerRequestGate) finish() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.active--
	if g.active == 0 && g.idle != nil {
		close(g.idle)
		g.idle = nil
	}
}

func (g *listenerRequestGate) blockAndDrain(ctx context.Context) error {
	g.mu.Lock()
	if g.blocked {
		g.mu.Unlock()
		return errors.New("listener reload admission is already closed")
	}
	g.blocked = true
	if g.active == 0 {
		g.mu.Unlock()
		if err := ctx.Err(); err != nil {
			g.open()
			return err
		}
		return nil
	}
	idle := make(chan struct{})
	g.idle = idle
	g.mu.Unlock()
	select {
	case <-idle:
		if err := ctx.Err(); err != nil {
			g.open()
			return err
		}
		return nil
	case <-ctx.Done():
		g.open()
		return ctx.Err()
	}
}

func (g *listenerRequestGate) open() {
	g.mu.Lock()
	if !g.terminal {
		g.blocked = false
		g.idle = nil
	}
	g.mu.Unlock()
}

// closeForever prevents a failed reload or CA shutdown from reopening
// admission after a concurrent drainage timeout.
func (g *listenerRequestGate) closeForever() {
	g.mu.Lock()
	g.terminal = true
	g.blocked = true
	g.mu.Unlock()
}

func writeListenerReloadUnavailable(w http.ResponseWriter, acme bool) {
	w.Header().Set("Cache-Control", "no-store")
	if acme {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"type":"urn:ietf:params:acme:error:serverInternal","status":503,"detail":"ACME listener is reloading"}`))
		return
	}
	http.Error(w, "CA listener is reloading", http.StatusServiceUnavailable)
}
