// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package issuers

import (
	"bytes"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite/localkey"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/softkms"
)

func TestCompositeProviders(t *testing.T) {
	profiles := composite.Profiles()
	if len(profiles) != 18 {
		t.Fatal("incomplete signature catalog")
	}
	for _, profile := range profiles {
		name, err := profile.Name()
		must(t, err)
		for _, mode := range []string{"local", "software"} {
			if !profile.Available() {
				if profile != composite.MLDSA65BrainpoolP256 && profile != composite.MLDSA87BrainpoolP384 {
					t.Fatalf("unexpected unavailable profile %s", name)
				}
				t.Run(name+"/"+mode+"/unavailable", func(t *testing.T) {
					path := filepath.Join(t.TempDir(), "unavailable.key")
					if mode == "local" {
						_, err = localkey.CreateEncrypted(path, profile, password(t))
					} else {
						ref, e := softkms.CompositeReference(path)
						must(t, e)
						manager := &softkms.SoftKMS{}
						_, err = manager.CreateCompositePair(ref, profile, password(t))
					}
					if err == nil {
						t.Fatal("unavailable profile unexpectedly generated")
					}
					if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
						t.Fatal("created unsupported key")
					}
				})
				continue
			}
			t.Run(name+"/"+mode, func(t *testing.T) {
				// Each provider case has its own key file, password and manager.
				t.Parallel()
				f := pair(t, profile, mode == "software")
				subject := nameDER(t, "Issuing CA")
				der, err := f.source.CreateCSR(subject, f.spki)
				must(t, err)
				req, err := composite.ParseCertificateRequest(der, limits())
				must(t, err)
				info, err := composite.ParseSubjectPublicKeyInfo(f.spki, limits())
				must(t, err)
				if req.Profile() != profile || !bytes.Equal(req.SubjectDER(), subject) {
					t.Fatal("CSR binding")
				}
				must(t, req.VerifySignature(info.Key()))
				var nonce [32]byte
				_, err = rand.Read(nonce[:])
				must(t, err)
				must(t, f.source.CheckPossession(registry.Site{KeyPlan: f.source.Reference()}, f.spki, nonce[:]))
			})
		}
	}
}
