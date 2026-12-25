// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package issuers

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite/localkey"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/softkms"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func now() time.Time {
	return time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
}

func ec(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	return key
}

func nameDER(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := asn1.Marshal(pkix.Name{CommonName: name}.ToRDNSequence())
	must(t, err)
	return raw
}

func template(name string, n int64) *x509.Certificate {
	return &x509.Certificate{
		Subject:               pkix.Name{CommonName: name},
		SerialNumber:          big.NewInt(n),
		NotBefore:             now().Add(-time.Hour),
		NotAfter:              now().Add(time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
}

type parent struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func issueParent(t *testing.T, issuer *parent, name string, n int64) parent {
	t.Helper()
	key := ec(t)
	ca := template(name, n)
	cert, signer := ca, key
	if issuer != nil {
		cert, signer = issuer.cert, issuer.key
	}
	der, err := x509.CreateCertificate(rand.Reader, ca, cert, key.Public(), signer)
	must(t, err)
	parsed, err := x509.ParseCertificate(der)
	must(t, err)
	return parent{parsed, key}
}

func (p parent) list(t *testing.T, n int64, at time.Time, revoked int64) []byte {
	t.Helper()
	crl := &x509.RevocationList{
		Number:     big.NewInt(n),
		ThisUpdate: at,
		NextUpdate: at.Add(30 * time.Minute),
	}
	if revoked != 0 {
		crl.RevokedCertificateEntries = []x509.RevocationListEntry{{
			SerialNumber:   big.NewInt(revoked),
			RevocationTime: at,
			ReasonCode:     2,
		}}
	}
	der, err := x509.CreateRevocationList(rand.Reader, crl, p.cert, p.key)
	must(t, err)
	return der
}

type fixture struct {
	source Source
	spki   []byte
}

func password(t *testing.T) []byte {
	p := []byte(rand.Text())
	t.Cleanup(func() { clear(p) })
	return p
}

func single(t *testing.T, key crypto.Signer) fixture {
	t.Helper()
	pass := password(t)
	path := filepath.Join(t.TempDir(), "issuing.key")
	_, err := pemutil.Serialize(key, pemutil.WithPKCS8(true), pemutil.WithPassword(pass), pemutil.ToFile(path, 0600))
	must(t, err)
	spki, err := publicDER(key.Public())
	must(t, err)
	_, alg, err := nativePublic(spki)
	must(t, err)
	return fixture{Local(alg, path, pass), spki}
}

func pair(t *testing.T, profile composite.Profile, soft bool) fixture {
	t.Helper()
	name, err := profile.Name()
	must(t, err)
	alg := decision.Algorithm{Name: name}
	pass := password(t)
	path := filepath.Join(t.TempDir(), "pair.key")
	if soft {
		ref, err := softkms.CompositeReference(path)
		must(t, err)
		manager := &softkms.SoftKMS{}
		spki, err := manager.CreateCompositePair(ref, profile, pass)
		must(t, err)
		return fixture{Software(alg, manager, ref, pass), spki}
	}
	spki, err := localkey.CreateEncrypted(path, profile, pass)
	must(t, err)
	return fixture{Local(alg, path, pass), spki}
}

func (f fixture) init(t *testing.T) (string, registry.Config) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "site")
	site, err := registry.Begin(dir, registry.Bolt, f.source.Reference(), sha256.Sum256([]byte("configuration")))
	must(t, err)
	der, err := f.source.CreateCSR(nameDER(t, "E1"), f.spki)
	must(t, err)
	cfg, err := registry.Resume(dir, site, der, f.source.CheckPossession)
	must(t, err)
	return dir, cfg
}

func (f fixture) request(t *testing.T, name string) registry.Enrollment {
	return registry.Enrollment{
		ID:         uuid.New(),
		Generation: uuid.New(),
		KeyRef:     f.source.Reference(),
		SPKI:       f.spki,
		SubjectDER: nameDER(t, name),
	}
}

// The parent is a separate test CA. Only the resulting public bytes enter
// the registry and catalog, never the parent's signer.
func (p parent) issue(t *testing.T, f fixture, cert *x509.Certificate) []byte {
	t.Helper()
	cert.MaxPathLenZero = true
	if pair, err := composite.ParseSubjectPublicKeyInfo(f.spki, limits()); err == nil {
		der, err := composite.CreateCompositeSubjectCertificate(cert, p.cert.Raw, pair.Key(), p.key, limits())
		must(t, err)
		return der
	}
	if slh, err := slhdsa.ParseSPKI(f.spki); err == nil {
		der, err := composite.CreateSLHSubjectCertificateFromIssuer(cert, p.cert.Raw, slh, p.key, limits())
		must(t, err)
		return der
	}
	pub, err := x509.ParsePKIXPublicKey(f.spki)
	must(t, err)
	der, err := x509.CreateCertificate(rand.Reader, cert, p.cert, pub, p.key)
	must(t, err)
	return der
}

func TestConcurrentGenerations(t *testing.T) {
	ml, err := mldsa.GenerateKey(mldsa.MLDSA65())
	must(t, err)
	slh, err := slhdsa.GenerateKey(rand.Reader, slhdsa.Profiles()[1])
	must(t, err)
	fixtures := []fixture{
		single(t, ec(t)),
		pair(t, composite.MLDSA44Ed25519, false),
		single(t, ml),
		single(t, slh),
		pair(t, composite.MLDSA44Ed25519, true),
	}
	dir, cfg := fixtures[0].init(t)
	store, err := registry.Open(dir, cfg)
	must(t, err)
	defer func() { must(t, store.Close()) }()
	root := issueParent(t, nil, "offline root", 1)
	pin := sha256.Sum256(root.cert.Raw)
	must(t, store.PinAnchor(root.cert.Raw, pin, now()))
	proof := root.list(t, 1, now(), 0)
	var paths []registry.Path
	for i, f := range fixtures {
		name := fmt.Sprintf("E%d", i+1)
		enrollment := f.request(t, name)
		if i == 0 {
			enrollment.ID = cfg.Site.Attempt
		}
		first, err := PrepareCSR(store, enrollment, f.source)
		must(t, err)
		if i == 0 {
			must(t, store.Close())
			store, err = registry.Open(dir, cfg)
			must(t, err)
		}
		second, err := PrepareCSR(store, enrollment, f.source)
		must(t, err)
		if i == 0 && sha256.Sum256(first) != cfg.CSR {
			t.Fatal("initial request regenerated")
		}
		if !bytes.Equal(first, second) {
			t.Fatal("CSR changed")
		}
		der := root.issue(t, f, template(name, int64(i+2)))
		path, err := store.RegisterPath(enrollment.Generation, enrollment.KeyRef, pin, [][]byte{der}, now())
		must(t, err)
		if _, err = Open(store, path, f.source, now()); err == nil {
			t.Fatal("missing parent evidence")
		}
		must(t, store.RecordParent(path, proof, now(), 60))
		paths = append(paths, path)
	}
	must(t, store.Close())
	store, err = registry.Open(dir, cfg)
	must(t, err)
	handles := make([]*Handle, len(paths))
	for i, path := range paths {
		handles[i], err = Open(store, path, fixtures[i].source, now())
		must(t, err)
	}
	c, err := NewCatalog(handles, []identity.PublicKey{}, len(handles))
	must(t, err)
	defer func() { must(t, c.Close()) }()
	for i, path := range paths {
		if handles[i].take() != nil {
			t.Fatal("ownership retained")
		}
		got, leaf, err := c.Ready(path.Generation, now())
		must(t, err)
		if !leaf || got != path {
			t.Fatal("incorrect generation binding")
		}
	}
	if _, _, err := c.Ready(uuid.New(), now()); !errors.Is(err, ErrClosed) {
		t.Fatal("generation fallback")
	}
	at := now().Add(time.Minute)
	h, err := Open(store, paths[0], fixtures[0].source, at)
	must(t, err)
	must(t, h.Close())
	if _, leaf, err := c.Ready(paths[0].Generation, at); err != nil || leaf {
		t.Fatal("stale status should limit issuance")
	}
	must(t, store.RecordParent(paths[0], root.list(t, 2, at, 0), at, 60))
	if _, leaf, err := c.Ready(paths[0].Generation, at); err != nil || !leaf {
		t.Fatal("fresh evidence failed")
	}
	must(t, store.RecordParent(paths[0], root.list(t, 3, at, 2), at, 60))
	if _, _, err := c.Ready(paths[0].Generation, at); err == nil {
		t.Fatal("revocation ignored")
	}
	if _, err := Open(store, paths[0], fixtures[0].source, at); err == nil {
		t.Fatal("reopened revoked CA")
	}
	id := paths[1].Generation
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if _, _, err := c.Ready(id, now()); err != nil && !errors.Is(err, ErrClosed) {
				t.Error(err)
			}
		})
	}
	must(t, c.Retire(id))
	wg.Wait()
	if _, _, err := c.Ready(id, now()); !errors.Is(err, ErrClosed) {
		t.Fatal("retired generation still available")
	}
	if _, leaf, err := c.Ready(paths[2].Generation, now()); err != nil || !leaf {
		t.Fatal("retired unrelated signer")
	}
	must(t, c.Close())
	if _, _, err := c.Ready(paths[2].Generation, now()); !errors.Is(err, ErrClosed) {
		t.Fatal("closed generation still available")
	}
}

func TestSourceBinding(t *testing.T) {
	f := pair(t, composite.MLDSA44Ed25519, false)
	g := pair(t, composite.MLDSA44Ed25519, true)
	simple := single(t, ec(t))
	source := f.source
	if fmt.Sprintf("%+v", source) != "<issuer source>" {
		t.Fatal("diagnostic leaked a credential")
	}
	if _, err := source.CreateCSR(nameDER(t, "name"), g.spki); err == nil {
		t.Fatal("substituted key")
	}
	if _, err := source.CreateCSR(nil, f.spki); err == nil {
		t.Fatal("empty name")
	}
	if _, err := source.CreateCSR(nameDER(t, "name"), simple.spki); err == nil {
		t.Fatal("wrong family")
	}
	if _, err := simple.source.CreateCSR(nameDER(t, "name"), single(t, ec(t)).spki); err == nil {
		t.Fatal("wrong local key")
	}
	if err := source.CheckPossession(registry.Site{}, f.spki, make([]byte, 32)); err == nil {
		t.Fatal("unbound site")
	}
	if err := source.CheckPossession(registry.Site{KeyPlan: source.Reference()}, f.spki, nil); err == nil {
		t.Fatal("empty proof")
	}
	for _, bad := range []Source{
		{},
		Local(source.profile, g.source.ref, g.source.password),
		Software(source.profile, &softkms.SoftKMS{}, source.ref, source.password),
		Software(source.profile, nil, g.source.ref, g.source.password),
		Token(source.profile, nil, registry.Digest{}, "pkcs11:id=01", "pkcs11:id=02"),
		Local(source.profile, source.ref, password(t)),
		Local(decision.Algorithm{Name: "unknown"}, source.ref, source.password),
	} {
		if _, err := bad.CreateCSR(nameDER(t, "name"), f.spki); err == nil {
			t.Fatal("provider fallback")
		}
	}
	key, err := source.open(f.spki)
	must(t, err)
	must(t, key.close())
	if key.prove([]byte("closed")) == nil {
		t.Fatal("composite handle still signs after close")
	}
	raw, err := os.ReadFile(simple.source.ref)
	must(t, err)
	defer clear(raw)
	must(t, os.WriteFile(simple.source.ref, append(raw, raw...), 0600))
	if _, err := simple.source.open(simple.spki); err == nil {
		t.Fatal("duplicate PEM")
	}
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	defer clear(ed)
	edFixture := single(t, ed)
	_, _ = edFixture.init(t)
}
