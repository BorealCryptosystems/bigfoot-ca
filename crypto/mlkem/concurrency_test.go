// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package mlkem

import (
	"bytes"
	"fmt"
	"sync"
	"testing"
)

func TestConcurrentEncapsulationAndDecapsulation(t *testing.T) {
	for _, profile := range profiles() {
		t.Run(string(profile), func(t *testing.T) {
			private, err := Generate(profile)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(private.Destroy)
			public, err := private.PublicKey()
			if err != nil {
				t.Fatal(err)
			}
			const workers = 8
			const iterations = 32
			var group sync.WaitGroup
			failures := make(chan error, workers)
			for range workers {
				group.Add(1)
				go func() {
					defer group.Done()
					for range iterations {
						ciphertext, secret, err := Encapsulate(public)
						if err != nil {
							failures <- err
							return
						}
						got, err := Decapsulate(private, ciphertext)
						if err == nil && !bytes.Equal(got, secret) {
							err = fmt.Errorf("shared secret mismatch")
						}
						clear(secret)
						clear(got)
						if err != nil {
							failures <- err
							return
						}
					}
				}()
			}
			group.Wait()
			close(failures)
			for err := range failures {
				t.Error(err)
			}
		})
	}
}
