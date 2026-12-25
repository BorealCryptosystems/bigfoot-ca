// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/uuid"
)

func engines(t *testing.T, f func(*testing.T, Engine)) {
	t.Helper()
	for _, engine := range []Engine{Bolt, BadgerV1, BadgerV2} {
		t.Run(string(engine), func(t *testing.T) { f(t, engine) })
	}
}
func digest(text string) Digest { return sha256.Sum256([]byte(text)) }
func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	return key
}

type fixture struct {
	dir string
	c   Config
	key *ecdsa.PrivateKey
	csr []byte
}

func (f fixture) prove(s Site, spki, challenge []byte) error {
	if s != f.c.Site || len(challenge) != 32 {
		return ErrInvalid
	}
	pub, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return ErrInvalid
	}
	key, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		return ErrInvalid
	}
	sig, err := ecdsa.SignASN1(rand.Reader, f.key, challenge)
	if err != nil || !ecdsa.VerifyASN1(key, challenge, sig) {
		return ErrInvalid
	}
	return nil
}
func begin(t *testing.T, engine Engine) fixture {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "ca")
	s, err := Begin(dir, engine, digest("key plan"), digest("configuration"))
	must(t, err)
	key := newKey(t)
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "issuer"}}, key)
	must(t, err)
	return fixture{dir: dir, c: Config{Site: s}, key: key, csr: csr}
}
func initFixture(t *testing.T, engine Engine) fixture {
	t.Helper()
	f := begin(t, engine)
	c, err := Resume(f.dir, f.c.Site, f.csr, f.prove)
	must(t, err)
	f.c = c
	return f
}

func (f fixture) open(t *testing.T) *Store {
	t.Helper()
	s, err := Open(f.dir, f.c)
	must(t, err)
	s.now = clock
	t.Cleanup(func() {
		if err := s.Close(); err != nil && err != ErrClosed {
			t.Error(err)
		}
	})
	return s
}

func snapshot(t *testing.T, path string) Digest {
	t.Helper()
	h := sha256.New()
	must(t, filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		h.Write([]byte(p))
		if !d.IsDir() {
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			sum := sha256.Sum256(b)
			h.Write(sum[:])
		}
		return nil
	}))
	var out Digest
	copy(out[:], h.Sum(nil))
	return out
}

func TestReopen(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		if s, err := ReadIntent(f.dir); err != nil || s != f.c.Site {
			t.Fatal("identity changed", err)
		}
		s := f.open(t)
		if _, err := Open(f.dir, f.c); err != ErrBusy {
			t.Fatal("second owner", err)
		}
		must(t, s.Close())
		if s.Close() != ErrClosed {
			t.Fatal("double close")
		}
		before := snapshot(t, f.dir)
		if c, err := Resume(f.dir, f.c.Site, f.csr, f.prove); err != nil || c != f.c {
			t.Fatal("published resume", err)
		}
		if snapshot(t, f.dir) != before {
			t.Fatal("published resume wrote files")
		}
		must(t, f.open(t).Close())
	})
}

func TestInitChecks(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := begin(t, engine)
		original := f.c.Site
		other := f
		other.key = newKey(t)
		before := snapshot(t, f.dir)
		wrong := original
		wrong.Attempt = uuid.New()
		if _, err := Resume(f.dir, wrong, f.csr, f.prove); err == nil {
			t.Fatal("foreign attempt")
		}
		if _, err := Resume(f.dir, original, f.csr, other.prove); err == nil {
			t.Fatal("unrelated key")
		}
		if _, err := Resume(f.dir, original, f.csr, nil); err == nil {
			t.Fatal("missing proof")
		}
		invalid := bytes.Clone(f.csr)
		invalid[len(invalid)-1] ^= 1
		if _, err := Resume(f.dir, original, invalid, f.prove); err == nil {
			t.Fatal("invalid CSR")
		}
		if snapshot(t, f.dir) != before {
			t.Fatal("failed proof changed state")
		}
		c, _, err := validateEnrollment(original, f.csr)
		must(t, err)
		must(t, publish(f.dir, bindingFile, c))
		csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "other"}}, f.key)
		must(t, err)
		if _, err := Resume(f.dir, original, csr, f.prove); err != ErrConflict {
			t.Fatal("changed CSR", err)
		}
		got, err := Resume(f.dir, original, f.csr, f.prove)
		must(t, err)
		if got != c {
			t.Fatal("lost binding")
		}
	})
}

func TestMissingOrInvalidSite(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		before := snapshot(t, f.dir)
		for _, alter := range []func(*Config){
			func(c *Config) { c.Site.Authority = uuid.New() },
			func(c *Config) { c.Site.Role = "mtc" },
			func(c *Config) { c.Site.Schema++ },
			func(c *Config) { c.Site.Domain = uuid.New() },
			func(c *Config) { c.Epoch++ },
			func(c *Config) { c.Revision++ },
			func(c *Config) { c.Site.Configuration = digest("other") },
		} {
			c := f.c
			alter(&c)
			if _, err := Open(f.dir, c); err == nil {
				t.Fatal("unbound store")
			}
		}
		if snapshot(t, f.dir) != before {
			t.Fatal("metadata changed on mismatch")
		}
		path := filepath.Join(f.dir, dataDir)
		must(t, os.Rename(path, filepath.Join(f.dir, "original")))
		reject := func() {
			t.Helper()
			before := snapshot(t, f.dir)
			if _, err := Open(f.dir, f.c); err == nil {
				t.Fatal("missing database accepted")
			}
			if _, err := Begin(f.dir, engine, f.c.Site.KeyPlan, f.c.Site.Configuration); err == nil {
				t.Fatal("init on established site")
			}
			if _, err := Resume(f.dir, f.c.Site, f.csr, f.prove); err == nil {
				t.Fatal("resume recreated store")
			}
			if snapshot(t, f.dir) != before {
				t.Fatal("refusal mutated site")
			}
		}
		reject()
		must(t, os.Mkdir(path, 0700))
		reject()
		db, err := openDB(path, engine, true, false)
		must(t, err)
		must(t, db.close())
		reject()
		if engine == Bolt {
			if bad, err := openDB(path, engine, true, false); err == nil {
				must(t, bad.close())
				t.Fatal("overwrote bbolt")
			}
		}
		must(t, os.Rename(path, filepath.Join(f.dir, "empty")))
		must(t, os.Rename(filepath.Join(f.dir, "original"), path))
		bad, err := openDB(path, engine, false, false)
		must(t, err)
		must(t, bad.update(func(tx transaction) error { return tx.set(encode([]byte("site")), []byte("invalid")) }))
		must(t, bad.close())
		reject()
	})
}

func TestCodec(t *testing.T) {
	if !bytes.Equal(encode([]byte("a"), []byte("bc")), []byte{1, 0, 0, 0, 1, 'a', 0, 0, 0, 2, 'b', 'c'}) {
		t.Fatal("encoding")
	}
	if !bytes.Equal(encode([]byte("ab"), []byte("c")), []byte{1, 0, 0, 0, 2, 'a', 'b', 0, 0, 0, 1, 'c'}) {
		t.Fatal("encoding")
	}
	for _, b := range [][]byte{nil, {2}, {1, 0}, {1, 0, 0, 0, 2, 'a'}, {1, 255, 255, 255, 255}, {1, 0, 0, 0, 1, 'a', 0}} {
		if _, err := decode(b, 1); !errors.Is(err, ErrInvalid) {
			t.Fatal("invalid framing")
		}
	}
}

func TestResumeBoundaries(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := begin(t, engine)
		foreign := filepath.Join(f.dir, "ca.json")
		must(t, os.WriteFile(foreign, []byte("{}"), 0600))
		before := snapshot(t, f.dir)
		if _, err := Resume(f.dir, f.c.Site, f.csr, f.prove); err == nil || snapshot(t, f.dir) != before {
			t.Fatal("unknown configuration allowed resume")
		}
		must(t, os.Remove(foreign))
		c, err := Resume(f.dir, f.c.Site, f.csr, f.prove)
		must(t, err)
		cfg := filepath.Join(f.dir, configFile)
		must(t, os.Remove(cfg))
		if _, err = Open(f.dir, c); err == nil {
			t.Fatal("opened unpublished site")
		}
		if got, err := Resume(f.dir, c.Site, f.csr, f.prove); err != nil || got != c {
			t.Fatal("failed to publish original site", err)
		}
		must(t, os.Remove(cfg))
		must(t, os.Rename(filepath.Join(f.dir, dataDir), filepath.Join(filepath.Dir(f.dir), "offline")))
		before = snapshot(t, f.dir)
		if _, err = Resume(f.dir, c.Site, f.csr, f.prove); err == nil || snapshot(t, f.dir) != before {
			t.Fatal("lost store recreated after completed init")
		}
	})
}
