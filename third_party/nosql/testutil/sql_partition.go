//go:build bigfoot_ra_faults

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package testutil

import (
	"io"
	"net"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// PartitionableSQL routes a single test client's connections to the real
// fixture on a private loopback port. No SQL or protocol response is produced
// here. Disconnect closes all existing streams and rejects new connections.
func PartitionableSQL(t testing.TB, backend SQLBackend) (SQLBackend, func(bool)) {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal("cannot bind fixture transport")
	}
	t.Cleanup(func() { _ = listener.Close() })
	var address string
	switch backend.Name {
	case "postgresql":
		u, err := url.Parse(backend.DSN)
		if err != nil || u.Host == "" || u.Query().Has("host") || u.Query().Has("port") {
			t.Fatal("expected a single PostgreSQL test URL")
		}
		address = u.Host
		u.Host = listener.Addr().String()
		backend.DSN = u.String()
	case "mysql":
		before, suffix, ok := strings.Cut(backend.DSN, "@tcp(")
		endpoint, after, end := strings.Cut(suffix, ")/")
		if !ok || !end {
			t.Fatal("expected a single MySQL TCP fixture")
		}
		address = endpoint
		backend.DSN = before + "@tcp(" + listener.Addr().String() + ")/" + after
	default:
		t.Fatal("unsupported test transport")
	}
	if _, _, err := net.SplitHostPort(address); err != nil {
		t.Fatal("fixture requires explicit host and port")
	}
	var mu sync.Mutex
	var workers sync.WaitGroup
	blocked := false
	clients := map[net.Conn]struct{}{}
	disconnect := func(stop bool) {
		mu.Lock()
		defer mu.Unlock()
		blocked = stop
		if stop {
			for client := range clients {
				_ = client.Close()
			}
		}
	}
	forward := func(client net.Conn) {
		defer workers.Done()
		defer func() { _ = client.Close(); mu.Lock(); delete(clients, client); mu.Unlock() }()
		upstream, err := net.DialTimeout("tcp", address, 5*time.Second)
		if err != nil {
			return
		}
		done := make(chan struct{})
		go func() { defer close(done); _, _ = io.Copy(client, upstream); _ = client.Close() }()
		_, _ = io.Copy(upstream, client)
		_ = upstream.Close()
		<-done
	}
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			if blocked {
				_ = client.Close()
			} else {
				clients[client] = struct{}{}
				workers.Add(1)
				go forward(client)
			}
			mu.Unlock()
		}
	}()
	t.Cleanup(func() { _ = listener.Close(); <-stopped; disconnect(true); workers.Wait() })
	return backend, disconnect
}
