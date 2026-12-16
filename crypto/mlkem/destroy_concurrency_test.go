// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package mlkem

import (
	"bytes"
	"errors"
	"sync"
	"testing"
)

func TestConcurrentDestroyAndPrivateOperations(t *testing.T) {
	for _, profile := range profiles() {
		t.Run(string(profile), func(t *testing.T) {
			key, err := Generate(profile)
			if err != nil {
				t.Fatal(err)
			}
			public, err := key.PublicKey()
			if err != nil {
				t.Fatal(err)
			}
			ciphertext, want, err := Encapsulate(public)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(want)
			const workers = 8
			const iterations = 64
			start := make(chan struct{})
			progress := make(chan struct{}, workers)
			failures := make(chan error, workers)
			var group sync.WaitGroup
			for range workers {
				group.Add(1)
				go func() {
					defer group.Done()
					reported := false
					defer func() {
						if !reported {
							progress <- struct{}{}
						}
					}()
					<-start
					for i := range iterations {
						got, err := Decapsulate(key, ciphertext)
						if err != nil && !errors.Is(err, ErrKey) {
							failures <- err
							return
						}
						if err == nil && !bytes.Equal(got, want) {
							failures <- errors.New("decapsulation changed across destruction")
							clear(got)
							return
						}
						clear(got)
						if i == 0 {
							progress <- struct{}{}
							reported = true
						}
						_, freshSecret, err := Encapsulate(public)
						if err != nil {
							failures <- err
							return
						}
						clear(freshSecret)
						encoded, err := MarshalPKCS8(key)
						if err != nil && !errors.Is(err, ErrKey) {
							failures <- err
							return
						}
						if err == nil {
							parsed, parseErr := ParsePKCS8(encoded)
							if parseErr != nil {
								failures <- parseErr
								clear(encoded)
								return
							}
							parsed.Destroy()
						}
						clear(encoded)
						if _, err := key.PublicKey(); err != nil && !errors.Is(err, ErrKey) {
							failures <- err
							return
						}
					}
				}()
			}
			close(start)
			// At least one worker has entered a private cryptographic call.
			<-progress
			key.Destroy()
			group.Wait()
			close(failures)
			for err := range failures {
				t.Error(err)
			}
			if _, err := MarshalPKCS8(key); !errors.Is(err, ErrKey) {
				t.Fatalf("export after concurrent destruction: %v", err)
			}
			if _, err := Decapsulate(key, ciphertext); !errors.Is(err, ErrKey) {
				t.Fatalf("decapsulation after concurrent destruction: %v", err)
			}
			if _, err := key.PublicKey(); !errors.Is(err, ErrKey) {
				t.Fatalf("public key after concurrent destruction: %v", err)
			}
		})
	}
}
