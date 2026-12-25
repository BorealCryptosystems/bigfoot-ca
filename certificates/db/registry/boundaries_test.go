// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
	"github.com/google/uuid"
)

func TestStoreSubstitution(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		a, b := initFixture(t, engine), initFixture(t, engine)
		path := filepath.Join(a.dir, dataDir)
		must(t, os.Rename(path, filepath.Join(a.dir, "saved")))
		must(t, os.Rename(filepath.Join(b.dir, dataDir), path))
		before := snapshot(t, a.dir)
		c, err := Published(a.dir)
		must(t, err)
		if c != a.c {
			t.Fatal("config changed")
		}
		if _, err := Open(a.dir, c); err != ErrStore {
			t.Fatal("foreign database")
		}
		if _, err := Resume(a.dir, c.Site, a.csr, a.prove); err != ErrStore {
			t.Fatal("foreign database on resume")
		}
		if before != snapshot(t, a.dir) {
			t.Fatal("modified foreign store")
		}
	})
}

func TestInterruptedPublish(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		must(t, os.Remove(filepath.Join(f.dir, configFile)))
		tmp, err := os.CreateTemp(f.dir, ".registry-*")
		must(t, err)
		_, err = tmp.WriteString("partial")
		must(t, err)
		must(t, tmp.Close())
		if _, err = Published(f.dir); err == nil {
			t.Fatal("temporary file treated as configuration")
		}
		c, err := Resume(f.dir, f.c.Site, f.csr, f.prove)
		must(t, err)
		data, err := os.ReadFile(tmp.Name())
		must(t, err)
		if string(data) != "partial" || c != f.c {
			t.Fatal("temporary file used or replaced")
		}
		must(t, f.open(t).Close())
		dir := filepath.Join(t.TempDir(), "without-intent")
		must(t, makeSite(dir))
		must(t, os.WriteFile(filepath.Join(dir, ".registry-123"), []byte("partial"), 0600))
		before := snapshot(t, dir)
		if _, err := Begin(dir, engine, c.Site.KeyPlan, c.Site.Configuration); err == nil {
			t.Fatal("restarted without original intent")
		}
		if _, err := Resume(dir, c.Site, f.csr, f.prove); err == nil || before != snapshot(t, dir) {
			t.Fatal("unbound resume")
		}
	})
}

func TestEnrollmentFormats(t *testing.T) {
	template := &x509.CertificateRequest{Subject: pkix.Name{CommonName: "Issuing CA"}}
	ck, err := composite.Generate(composite.MLDSA44Ed25519)
	must(t, err)
	csr, err := composite.CreateCertificateRequest(template, ck, derLimits())
	must(t, err)
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128f, slhdsa.Pure)
	must(t, err)
	sk, err := slhdsa.GenerateKey(rand.Reader, profile)
	must(t, err)
	slh, err := composite.CreateSLHCertificateRequest(template, sk, derLimits())
	must(t, err)
	f := begin(t, Bolt)
	for name, der := range map[string][]byte{"composite": csr, "slh": slh} {
		t.Run(name, func(t *testing.T) {
			cfg, spki, err := validateEnrollment(f.c.Site, der)
			must(t, err)
			if !cfg.valid() || cfg.PublicKey != sha256.Sum256(spki) || cfg.CSR != sha256.Sum256(der) {
				t.Fatal("missing binding")
			}
			altered := bytes.Clone(der)
			altered[len(altered)-1] ^= 1
			if _, _, err := validateEnrollment(f.c.Site, altered); err == nil {
				t.Fatal("invalid signature")
			}
		})
	}
}

func TestSeparateKeyRoles(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		e := primary(t, s, f)
		r, _ := planWithKey(t, e, 88, "issuer", e.cert.RawSubjectPublicKeyInfo)
		if _, err := s.Reserve(r); err != ErrConflict {
			t.Fatal("issuer as leaf", err)
		}
		other := ca(t, "Next", newKey(t), nil, 4)
		pin := sha256.Sum256(other.cert.Raw)
		must(t, s.PinAnchor(other.cert.Raw, pin, clock()))
		if _, err := s.RegisterPath(uuid.New(), f.c.Site.KeyPlan, pin, nil, clock()); err != ErrConflict {
			t.Fatal("reused reference", err)
		}
		future := ca(t, "Future", newKey(t), nil, 5)
		r, _ = planWithKey(t, e, 88, "subject", future.cert.RawSubjectPublicKeyInfo)
		_, err := s.Reserve(r)
		must(t, err)
		if err := s.PinAnchor(future.cert.Raw, sha256.Sum256(future.cert.Raw), clock()); err != ErrConflict {
			t.Fatal("promoted subject key", err)
		}
		r.Principal = digest("another caller")
		if _, err := s.Reserve(r); err != ErrMissing {
			t.Fatal("foreign intent", err)
		}
	})
}

func TestPredecessor(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		e := primary(t, s, f)
		r, tbs := plan(t, e, 61, "initial")
		r.Protocol = Native
		r.Order = Digest{}
		r.Account = Digest{}
		id, err := s.Reserve(r)
		must(t, err)
		next, ntbs := planWithKey(t, e, 62, "renewal", r.SPKI)
		next.Protocol = Native
		next.Order = Digest{}
		next.Account = Digest{}
		next.Operation = Renew
		next.Previous = id
		if _, err := s.Reserve(next); err != ErrMissing {
			t.Fatal("pending predecessor", err)
		}
		must(t, s.Complete(id, sign(t, e, tbs), clock()))
		root := ca(t, "Foreign issuer", newKey(t), nil, 63)
		pin := sha256.Sum256(root.cert.Raw)
		must(t, s.PinAnchor(root.cert.Raw, pin, clock()))
		path, err := s.RegisterPath(uuid.New(), digest("foreign issuer"), pin, nil, clock())
		must(t, err)
		for _, op := range []Operation{Renew, Rekey} {
			for name, change := range map[string]func(*Request){
				"protocol":    func(x *Request) { x.Protocol = RA },
				"provisioner": func(x *Request) { x.Provisioner = digest("other") },
				"principal":   func(x *Request) { x.Principal = digest("other") },
				"profile":     func(x *Request) { x.Profile = digest("other") },
				"generation":  func(x *Request) { x.Path = path },
			} {
				bad := next
				bad.Operation = op
				if op == Rekey {
					fresh, _ := plan(t, e, 62, "fresh")
					bad.SPKI = fresh.SPKI
				}
				change(&bad)
				if _, err := s.Reserve(bad); err != ErrConflict {
					t.Fatalf("%s %s: %v", op, name, err)
				}
			}
		}
		renewed, err := s.Reserve(next)
		must(t, err)
		must(t, s.Complete(renewed, sign(t, e, ntbs), clock()))
		fresh, changed := plan(t, e, 63, "new key")
		fresh.Protocol = Native
		fresh.Order = Digest{}
		fresh.Account = Digest{}
		fresh.Operation = Rekey
		fresh.Previous = renewed
		newID, err := s.Reserve(fresh)
		must(t, err)
		must(t, s.Complete(newID, sign(t, e, changed), clock()))
		first, ftbs := plan(t, e, 64, "acme")
		firstID, err := s.Reserve(first)
		must(t, err)
		must(t, s.Complete(firstID, sign(t, e, ftbs), clock()))
		replacement, _ := plan(t, e, 65, "replaces")
		replacement.Previous = firstID
		replacement.Account = digest("other")
		if _, err := s.Reserve(replacement); err != ErrConflict {
			t.Fatal("foreign account", err)
		}
	})
}

func TestResidualBounds(t *testing.T) {
	for _, name := range []string{"count", "directory", "size", "suffix"} {
		t.Run(name, func(t *testing.T) {
			f := begin(t, Bolt)
			path := filepath.Join(f.dir, ".registry-1")
			switch name {
			case "count":
				for i := range 17 {
					must(t, os.WriteFile(path+strconv.Itoa(i), nil, 0600))
				}
			case "directory":
				must(t, os.Mkdir(path, 0700))
			case "size":
				must(t, os.WriteFile(path, make([]byte, maxRecord+1), 0600))
			case "suffix":
				must(t, os.WriteFile(path+"x", nil, 0600))
			}
			before := snapshot(t, f.dir)
			if _, err := Resume(f.dir, f.c.Site, f.csr, f.prove); err != ErrStore || snapshot(t, f.dir) != before {
				t.Fatal("invalid residual accepted", err)
			}
		})
	}
}

func TestCompositeRoleSeparation(t *testing.T) {
	key, err := composite.Generate(composite.MLDSA44Ed25519)
	must(t, err)
	defer key.Destroy()
	public, err := key.PublicKey()
	must(t, err)
	der, err := composite.MarshalSubjectPublicKeyInfo(public, derLimits())
	must(t, err)
	pair, err := identity.ParseSPKI(der)
	must(t, err)
	raw := public.Bytes()
	spki, err := x509.MarshalPKIXPublicKey(ed25519.PublicKey(raw[len(raw)-ed25519.PublicKeySize:]))
	must(t, err)
	part, err := identity.ParseSPKI(spki)
	must(t, err)
	if !pair.Components()[1].Equal(part) {
		t.Fatal("wrong component")
	}
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		e := primary(t, s, f)
		must(t, s.run(true, func(tx transaction) error { return s.protectCA(tx, pair) }))
		r, _ := planWithKey(t, e, 90, "component", spki)
		if _, err := s.Reserve(r); err != ErrConflict {
			t.Fatal("composite component reused", err)
		}
	})
}
