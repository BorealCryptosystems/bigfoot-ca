// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package cautils

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/pki"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
)

func TestACMEKEMCompositeIssuerBinary(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		t.Skip("requires BIGFOOT_CLI_BIN")
	}
	issuers := []composite.Profile{composite.MLDSA44Ed25519, composite.MLDSA65P256, composite.MLDSA87P384}
	if os.Getenv("BIGFOOT_FULL_ISSUANCE") == "1" {
		issuers = composite.Profiles()
		if len(issuers) != 18 {
			t.Fatal("incomplete composite issuer inventory")
		}
	}
	for _, profile := range issuers {
		if !profile.Available() {
			t.Fatal("required composite issuer is unavailable")
		}
		name, err := profile.Name()
		if err != nil {
			t.Fatal(err)
		}
		t.Run(name, func(t *testing.T) {
			testKEMIssuerLifecycle(t, binary, nil, profile)
		})
	}
}

func configureKEMCompositeIssuer(t *testing.T, cfg *config.Config, profile composite.Profile, dir string) authority.Option {
	t.Helper()
	t.Setenv("BIGFOOTPATH", dir)
	name, err := profile.Name()
	if err != nil {
		t.Fatal(err)
	}
	instance, err := pki.New(apiv1.Options{Type: apiv1.SoftCAS, IsCreator: true},
		pki.WithX509Profile(name), pki.WithDNSNames([]string{"127.0.0.1"}))
	if err != nil {
		t.Fatal(err)
	}
	instance.Root = []string{filepath.Join(dir, "root.pem")}
	instance.RootKey = []string{filepath.Join(dir, "root.key")}
	instance.Intermediate = filepath.Join(dir, "issuer.pem")
	instance.IntermediateKey = filepath.Join(dir, "issuer.key")
	password := []byte(rand.Text())
	t.Cleanup(func() { clear(password) })
	if err := instance.GenerateCompositeHierarchy("KEM issuer", "KEM test", password, nil); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{instance.Root[0], instance.Intermediate} {
		if err := os.WriteFile(path, instance.Files[path], 0600); err != nil {
			t.Fatal(err)
		}
	}
	cfg.Root = []string{instance.Root[0]}
	cfg.IntermediateCert = instance.Intermediate
	cfg.IntermediateKey = instance.IntermediateKey
	cfg.FederatedRoots = nil
	cfg.AuthorityConfig.X509Profile = name
	cfg.AuthorityConfig.Provisioners = nil
	return authority.WithPassword(password)
}

// Count externally visible effects and preserve the order of RFC 9773
// lookups. A deliberate disconnect is armed for one real finalized order.
type kemLifecycleProof struct {
	mu                               sync.Mutex
	ari                              []string
	created, finalized, disconnected atomic.Int64
	loseFinalization                 atomic.Bool
}

func (p *kemLifecycleProof) observe(w http.ResponseWriter, r *http.Request, router http.Handler) {
	switch {
	case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/renewal-info/"):
		p.mu.Lock()
		p.ari = append(p.ari, path.Base(r.URL.Path))
		p.mu.Unlock()
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/new-order"):
		p.created.Add(1)
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/finalize"):
		p.finalized.Add(1)
		if p.loseFinalization.CompareAndSwap(true, false) {
			// Let the real server persist the result and produce its response.
			// Discard the body independently of buffering and SPKI length.
			router.ServeHTTP(&discardFinalization{ResponseWriter: w}, r)
			p.disconnected.Add(1)
			panic(http.ErrAbortHandler)
		}
	}
}

type discardFinalization struct {
	http.ResponseWriter
}

func (*discardFinalization) WriteHeader(int) {}

func (*discardFinalization) Write(b []byte) (int, error) {
	return len(b), nil
}

func (p *kemLifecycleProof) check(t *testing.T, cfg *config.Config, cert, key string, profile mlkem.Profile,
	store *acmeNoSQL.DB, from, until time.Time, compositeIssuer bool,
) {
	t.Helper()
	anchors, err := readKEMCertificateBundle(cfg.Root[0])
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := readKEMCertificateBundle(cfg.IntermediateCert)
	if err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	lookups := p.ari
	p.ari = nil
	p.mu.Unlock()
	if len(lookups) != 2 {
		t.Fatalf("expected two ARI lookups, got %d", len(lookups))
	}
	var last *x509.Certificate
	for i, suffix := range []string{"", ".renew", ".rekey"} {
		chain, err := readKEMCertificateBundle(cert + suffix)
		if err != nil || len(chain) < 2 || composite.VerifyKEMChain(chain, anchors, time.Now()) != nil ||
			!bytes.Equal(chain[1].Raw, issuer[0].Raw) || composite.HasRFC10073CertificateSignature(chain[0].Raw) != compositeIssuer {
			t.Fatalf("unverified issuer for step %d", i)
		}
		leaf := chain[0]
		secret := key
		if i == 2 {
			secret += ".rekey"
		}
		verifyKEMSubjectKey(t, secret, profile, leaf)
		ref, err := readOrderReference(cert + suffix + ".order")
		if err != nil {
			t.Fatal(err)
		}
		order, err := store.GetOrder(t.Context(), path.Base(ref))
		if err != nil || order.Status != acme.StatusValid || order.PoP == nil ||
			!bytes.Equal(order.PoP.SubjectSPKI, leaf.RawSubjectPublicKeyInfo) {
			t.Fatalf("order and leaf SPKI mismatch at step %d", i)
		}
		index, err := store.GetCertificateBySerial(t.Context(), leaf.SerialNumber.String())
		if err != nil || index.OrderID != order.ID || index.AccountID != order.AccountID || index.ID != order.CertificateID {
			t.Fatal("certificate index does not match the order")
		}
		if last == nil {
			if order.Replaces != "" || !order.NotBefore.Equal(from) || !order.NotAfter.Equal(until) ||
				!leaf.NotBefore.Equal(from) || !leaf.NotAfter.Equal(until) {
				t.Fatalf("requested validity not retained: order offsets %v / %v, leaf offsets %v / %v",
					order.NotBefore.Sub(from), order.NotAfter.Sub(until), leaf.NotBefore.Sub(from), leaf.NotAfter.Sub(until))
			}
		} else {
			id, err := acme.ARIIdentifier(last)
			if err != nil || lookups[i-1] != id || order.Replaces != id || leaf.SerialNumber.Cmp(last.SerialNumber) == 0 ||
				bytes.Equal(leaf.RawSubjectPublicKeyInfo, last.RawSubjectPublicKeyInfo) != (i == 1) {
				t.Fatal("invalid RFC 9773 or replacement key binding")
			}
		}
		last = leaf
	}
}

func verifyKEMSubjectKey(t *testing.T, file string, profile mlkem.Profile, leaf *x509.Certificate) {
	t.Helper()
	password, err := os.ReadFile(filepath.Join(filepath.Dir(file), "password.txt"))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(password)
	raw, err := readRecoveryKey(file, password)
	if err != nil {
		t.Fatal(err)
	}
	key, ok := raw.(*mlkem.PrivateKey)
	if !ok {
		t.Fatal("wrong key type")
	}
	defer key.Destroy()
	pub, err := key.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	spki, err := mlkem.MarshalSPKI(pub)
	if err != nil || key.Profile() != profile || !bytes.Equal(leaf.RawSubjectPublicKeyInfo, spki) {
		t.Fatal("certificate SPKI differs from the encrypted key")
	}
}

func (p *kemLifecycleProof) checkLostResponse(t *testing.T, binary string, trusted, enroll []string, profile mlkem.Profile, cert, key string,
	store *acmeNoSQL.DB, reading *atomic.Bool, unexpected *atomic.Int64,
) {
	t.Helper()
	created, finalized, lost := p.created.Load(), p.finalized.Load(), p.disconnected.Load()
	p.loseFinalization.Store(true)
	file := cert + ".ref"
	args := append([]string{"ca", "certificate"}, trusted...)
	args = append(args, enroll...)
	args = append(args, "--order-file", file, "127.0.0.1", cert, key)
	out, err := exec.CommandContext(t.Context(), binary, args...).CombinedOutput()
	if err == nil || p.disconnected.Load() != lost+1 {
		t.Fatal("the CLI did not observe the lost finalization response")
	}
	if _, err := os.Lstat(cert); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("certificate installed after interrupted finalization")
	}
	ref, err := readOrderReference(file)
	if err != nil || bytes.Contains(out, []byte(ref)) || !bytes.Contains(out, []byte(file)) ||
		!bytes.Contains(out, []byte("ready, finalization not confirmed")) {
		t.Fatal("missing or unsafe lost-response diagnostic")
	}
	order, err := store.GetOrder(t.Context(), path.Base(ref))
	if err != nil || order.Status != acme.StatusValid || order.PoP == nil {
		t.Fatal("real finalization did not commit before the disconnect")
	}
	reading.Store(true)
	defer reading.Store(false)
	args = append([]string{"ca", "certificate"}, trusted...)
	args = append(args, "--retrieve-order", "--order-file", file, "--provisioner", "pop-acme", "--kty", string(profile), "127.0.0.1", cert, key)
	if err := exec.CommandContext(t.Context(), binary, args...).Run(); err != nil {
		t.Fatal("lost-response recovery failed")
	}
	bundle, err := readKEMCertificateBundle(cert)
	if err != nil || !bytes.Equal(order.PoP.SubjectSPKI, bundle[0].RawSubjectPublicKeyInfo) ||
		p.created.Load() != created+1 || p.finalized.Load() != finalized+1 || unexpected.Load() != 0 {
		t.Fatal("lost-response recovery changed the key or repeated the operation")
	}
}

func checkKEMLifecycleRefusals(t *testing.T, binary string, trusted []string, cert, key, otherRoot string, requests *atomic.Int64) {
	t.Helper()
	out := cert + ".refused"
	reject := func(command string, options, args []string, diagnostic string) {
		t.Helper()
		before := requests.Load()
		argv := append([]string{"ca", command}, options...)
		result, err := exec.CommandContext(t.Context(), binary, append(argv, args...)...).CombinedOutput()
		if err == nil || requests.Load() != before || !bytes.Contains(result, []byte(diagnostic)) {
			t.Fatalf("unsafe %s input did not stop before network access (%s)", command, diagnostic)
		}
		for _, file := range []string{out, out + ".order", out + ".key"} {
			if _, err := os.Lstat(file); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("unsafe input created a file")
			}
		}
	}
	other := append([]string(nil), trusted...)
	for i, flag := range other {
		if flag == "--ca-root" {
			other[i+1] = otherRoot
		}
	}
	reject("renew", other, []string{"--out", out, cert, key}, "unverified prior KEM certificate")
	reject("rekey", other, []string{"--out-cert", out, "--out-key", out + ".key", cert, key}, "unverified prior KEM certificate")
	reject("renew", trusted, []string{"--out", out, "--force", cert, key}, "--force is not supported")
	reject("rekey", trusted, []string{"--out-cert", out, "--out-key", out + ".key", "--kty", "ML-KEM-768", cert, key}, "--kty is not supported")
	reject("certificate", trusted, []string{"--kty", "ML-KEM-512", "--attestation-ca-root", otherRoot, "127.0.0.1", out, out + ".key"}, "--attestation-ca-root is not supported")
	reject("certificate", trusted, []string{"--kty", "ML-KEM-512", "--contact", "test@example.test", "127.0.0.1", out, out + ".key"}, "only when creating")
	encrypted, err := os.ReadFile(key)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(encrypted)
	bad := key + ".bad"
	rejectKey := func(contents []byte, mode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(bad, contents, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(bad, mode); err != nil {
			t.Fatal(err)
		}
		reject("renew", trusted, []string{"--out", out, cert, bad}, "local encrypted KEM key")
	}
	rejectKey([]byte("-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----\n"), 0600)
	rejectKey(bytes.Repeat(encrypted, 2), 0600)
	if runtime.GOOS != "windows" {
		rejectKey(encrypted, 0644)
	}
	reject("rekey", trusted, []string{"--out-cert", out, "--out-key", out + ".key", cert, filepath.Dir(key)}, "local encrypted KEM key")
}
