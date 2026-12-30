// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package stepcas

import (
	"net"
	"testing"
)

// Fail at the transport boundary without DNS, a remote service, or a fake CA.
// Keep the port owned until cleanup so another process cannot satisfy the call.
func failedAuthorityURL(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			if err := connection.Close(); err != nil {
				t.Errorf("close rejected connection: %v", err)
			}
		}
	}()
	t.Cleanup(func() {
		if err := listener.Close(); err != nil {
			t.Errorf("close failure endpoint: %v", err)
		}
		<-done
	})
	return "https://" + listener.Addr().String()
}
