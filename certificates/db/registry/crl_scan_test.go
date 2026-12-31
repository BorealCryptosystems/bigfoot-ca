// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"crypto/x509"
	"encoding/binary"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/smallstep/nosql/testutil"
)

// The setup deliberately uses the ordinary registry transaction and is
// outside the timed guard installation. No certificate count is implied.
func TestSharedCRLCleanupScale(t *testing.T) {
	for _, target := range testutil.SQLBackends(t) {
		t.Run(target.Name, func(t *testing.T) {
			f, a := sharedFixture(t, target)
			issuer := guardIssuer(t, a, f)
			scope := crlRegister(t, a, issuer, crlFirstURL)
			private, err := x509.MarshalPKCS8PrivateKey(issuer.key)
			must(t, err)
			defer clear(private)
			n := 0
			for _, volume := range []int{10000, 100000} {
				for n < volume {
					must(t, a.run(true, func(tx transaction) error {
						for range 500 {
							k := f.c.index("history", binary.BigEndian.AppendUint64(nil, uint64(n)))
							if err := tx.set(k, []byte("historical record")); err != nil {
								return err
							}
							n++
						}
						return nil
					}))
				}
				node := uuid.New()
				for trial := 1; trial <= 3; trial++ {
					grant, tbs := crlPublishGrant(t, a, issuer, scope)
					in := crlProcessInput{Config: f.c, Replica: node, Certificates: [][]byte{issuer.cert.Raw}, PrivateKeys: [][]byte{private}, Paths: []Path{issuer.path}, Grants: []PublicationAuthorization{grant}, TBS: [][]byte{tbs}}
					worker := startRegistryProcess(t, "TestSharedCRLProcesses", target.Name, "A", in)
					wantProcessEvent(t, worker, "ready")
					worker.commandInput(t, "first")
					wantProcessEvent(t, worker, "signer-started")
					must(t, worker.command.Process.Kill())
					if err := <-worker.exit; err == nil {
						t.Fatal("terminated worker reported success")
					}
					before := crlRead(t, a, scope)
					if before.Pending == nil || *before.Pending != grant.Reservation {
						t.Fatal("missing pending CRL")
					}
					peer := sharedPeer(t, target, f.c)
					start := time.Now()
					_, err := NewSharedGuard([]*Store{peer}, time.Second, 8, node)
					t.Logf("entries=%d guard_us=%d trial=%d", volume, time.Since(start).Microseconds(), trial)
					must(t, err)
					after := crlRead(t, a, scope)
					if after.Pending != nil || after.Reserved != before.Reserved {
						t.Fatal("incomplete CRL not retired or number reused")
					}
				}
			}
		})
	}
}
