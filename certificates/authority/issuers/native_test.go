// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package issuers

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

type nativeSite struct {
	*activationSite
	g       *registry.Guard
	head    registry.Revision
	catalog *Catalog
}

func openNativeSite(t *testing.T, issuer crypto.Signer, roles []identity.PublicKey, publish bool) *nativeSite {
	t.Helper()
	return openNativeFixture(t, single(t, issuer), roles, publish)
}

func openNativeFixture(t *testing.T, source fixture, roles []identity.PublicKey, publish bool) *nativeSite {
	t.Helper()
	f := activationSetup(t, source)
	f.register(t)
	g := activationGuard(t, f)
	c := f.catalog(t, roles)
	ctx := t.Context()
	if publish {
		ref, err := f.store.RegisterCRLScope(registry.CRLScope{Owner: f.spec.Path, IDP: testPoint})
		must(t, err)
		f.spec.CRLScope = ref
		f.spec.State = decision.Prepared
		_, err = c.Activate(ctx, g, f.store, f.candidate(t, roles))
		must(t, err)
		f.spec.State = decision.Active
	}
	a := f.candidate(t, roles)
	if publish {
		grant := listAuthorization(t, f.store, f.spec.Path, f.spec.CRLScope, f.spec.KeyRef, f.spec.Profile)
		at := time.Now().UTC().Truncate(time.Second)
		grant.Candidate = a.Candidate
		grant.Policy.Issuer.PublishCRL = decision.Allow
		reservation, _, err := c.SignCRL(ctx, g, f.store, grant, at, at.Add(time.Hour))
		must(t, err)
		grant.Reservation = reservation
		der, err := g.ReadbackCRL(f.store, grant, testPoint)
		must(t, err)
		must(t, g.ConfirmCRL(ctx, f.store, grant, map[string][]byte{testPoint: der}))
	}
	head, err := c.Activate(ctx, g, f.store, a)
	must(t, err)
	return &nativeSite{activationSite: f, g: g, head: head, catalog: c}
}

func (f *nativeSite) request(t *testing.T, key crypto.Signer) (registry.Authorization, []byte, *x509.Certificate) {
	t.Helper()
	csr := &x509.CertificateRequest{Subject: pkix.Name{CommonName: "native.example"}, DNSNames: []string{"native.example"}}
	der, err := x509.CreateCertificateRequest(rand.Reader, csr, key)
	must(t, err)
	parsed, err := x509.ParseCertificateRequest(der)
	must(t, err)
	return f.authorized(t, der, parsed)
}

func (f *nativeSite) authorized(t *testing.T, der []byte, parsed *x509.CertificateRequest) (registry.Authorization, []byte, *x509.Certificate) {
	t.Helper()
	selection := registry.Selection{
		Protocol:    registry.Native,
		Provisioner: "test",
		Intent:      sha256.Sum256([]byte(uuid.NewString())),
		Principal:   sha256.Sum256([]byte("authenticated test principal")),
		RequestHash: sha256.Sum256(append([]byte("test request"), der...)),
		CSRHash:     sha256.Sum256(der),
	}
	assignment, err := f.g.AssignIssuer(t.Context(), f.store, f.head, selection)
	must(t, err)
	publication := f.spec.CRLScope
	if publication == (registry.Digest{}) {
		publication = sha256.Sum256([]byte("no publication"))
	}
	r := registry.Request{
		Protocol:    selection.Protocol,
		Operation:   registry.Issue,
		Assignment:  assignment,
		Path:        assignment.Path,
		Revision:    f.head.Number,
		Intent:      selection.Intent,
		Principal:   selection.Principal,
		Provisioner: sha256.Sum256([]byte(selection.Provisioner)),
		RequestHash: selection.RequestHash,
		CSRHash:     selection.CSRHash,
		Proof:       sha256.Sum256(parsed.Signature),
		Profile:     sha256.Sum256([]byte("test profile")),
		Publication: publication,
	}
	now := time.Now().UTC().Truncate(time.Second)
	template := &x509.Certificate{
		Subject:               parsed.Subject,
		DNSNames:              parsed.DNSNames,
		PublicKey:             parsed.PublicKey,
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(15 * time.Minute),
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		ExtraExtensions:       []pkix.Extension{{Id: []int{1, 2, 3, 4}, Value: []byte{5, 0}}},
	}
	_, alg, err := decision.ParseSigningKey(parsed.RawSubjectPublicKeyInfo)
	must(t, err)
	mask, ok := decision.ExtendedUsages(template.ExtKeyUsage)
	if !ok {
		t.Fatal("invalid usage")
	}
	scope := decision.Scope{
		Protocol:    decision.Native,
		Generation:  r.Path.Generation,
		Provisioner: selection.Provisioner,
		Population:  "all",
		Signer:      f.spec.Profile,
		Subject:     decision.Profile{Algorithm: alg, Usage: template.KeyUsage, Extended: mask},
	}
	policy := decision.Policy{
		Scope:              scope,
		Global:             decision.Rights{Issue: decision.Allow},
		CertificateSigning: decision.Permitted,
	}
	facts := decision.Request{
		Scope: scope, Intent: decision.Issue, Proof: decision.SignedRequest,
		Authorized: true, State: decision.Active, SigningReady: true, LeafReady: true,
		SignerKey: decision.Clear, Key: decision.Clear,
	}
	return registry.Authorization{Original: r, Facts: facts, Initial: policy, Current: policy}, der, template
}

func TestCatalogNativeSignatures(t *testing.T) {
	check := func(t *testing.T, issuer, subject crypto.Signer) {
		f := openNativeSite(t, issuer, []identity.PublicKey{}, false)
		auth, csr, template := f.request(t, subject)
		r := auth.Original
		ctx := t.Context()
		result, err := f.catalog.IssueNative(ctx, f.g, f.store, f.head, auth, csr, template)
		must(t, err)
		if template.SerialNumber != nil || template.SubjectKeyId != nil || auth.Original.SPKI != nil {
			t.Fatal("mutated input")
		}
		reservation, err := f.store.ByIntent(registry.Native, r.Intent, r.Principal)
		must(t, err)
		path, err := f.store.LoadPath(r.Path)
		must(t, err)
		parent, err := x509.ParseCertificate(path.DER[len(path.DER)-1])
		must(t, err)
		leaf, err := x509.ParseCertificate(result.Leaf)
		must(t, err)
		must(t, leaf.CheckSignatureFrom(parent))
		must(t, leaf.VerifyHostname(template.DNSNames[0]))
		req := reservation.Request
		if reservation.ID != result.ID || req.Path != r.Path || req.Assignment != r.Assignment ||
			!bytes.Equal(leaf.RawSubjectPublicKeyInfo, req.SPKI) || leaf.SerialNumber.String() != req.Serial ||
			leaf.SerialNumber.BitLen() > 128 || len(leaf.SubjectKeyId) == 0 || req.CSRHash != r.CSRHash ||
			req.TBSHash != sha256.Sum256(leaf.RawTBSCertificate) || result.Fingerprint != sha256.Sum256(result.Leaf) ||
			!slices.ContainsFunc(leaf.Extensions, func(e pkix.Extension) bool {
				return e.Id.Equal([]int{1, 2, 3, 4}) && bytes.Equal(e.Value, []byte{5, 0})
			}) {
			t.Fatal("missing or incorrect durable binding")
		}
		if replay, err := f.catalog.IssueNative(ctx, f.g, f.store, f.head, auth, csr, template); !errors.Is(err, registry.ErrConflict) || len(replay.Leaf) != 0 {
			t.Fatal("duplicate intent accepted", err)
		}
		must(t, f.catalog.Close())
		must(t, f.store.Close())
		f.openSite(t)
		g := activationGuard(t, f.activationSite)
		observed, err := g.Observe(f.store, result.ID)
		must(t, err)
		if observed.State != registry.EffectIssued || observed.Delivery != registry.DeliveryRecorded || observed.Fingerprint != result.Fingerprint {
			t.Fatal("incomplete receipt on reopening")
		}
		if denied, err := g.Deliver(ctx, f.store, result.ID, sha256.Sum256([]byte("different principal"))); !errors.Is(err, registry.ErrMissing) || len(denied.Leaf) != 0 {
			t.Fatal("foreign read allowed", err)
		}
		recovered, err := g.Deliver(ctx, f.store, result.ID, r.Principal)
		must(t, err)
		if !bytes.Equal(recovered.Leaf, result.Leaf) {
			t.Fatal("leaf changed after restart")
		}
	}
	t.Run("ECDSA", func(t *testing.T) {
		k, err := mldsa.GenerateKey(mldsa.MLDSA87())
		must(t, err)
		check(t, ec(t), k)
	})
	t.Run("RSA", func(t *testing.T) {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		must(t, err)
		check(t, k, ec(t))
	})
	t.Run("Ed25519", func(t *testing.T) {
		_, k, err := ed25519.GenerateKey(rand.Reader)
		must(t, err)
		check(t, k, ec(t))
	})
	t.Run("ML-DSA-44", func(t *testing.T) {
		k, err := mldsa.GenerateKey(mldsa.MLDSA44())
		must(t, err)
		check(t, k, ec(t))
	})
	t.Run("ML-DSA-65", func(t *testing.T) {
		k, err := mldsa.GenerateKey(mldsa.MLDSA65())
		must(t, err)
		check(t, k, ec(t))
	})
	t.Run("ML-DSA-87", func(t *testing.T) {
		k, err := mldsa.GenerateKey(mldsa.MLDSA87())
		must(t, err)
		check(t, k, ec(t))
	})
}

func TestCatalogNativeRefusals(t *testing.T) {
	role := ec(t)
	spki, err := x509.MarshalPKIXPublicKey(role.Public())
	must(t, err)
	roleKey, err := identity.ParseSPKI(spki)
	must(t, err)
	issuer := ec(t)
	f := openNativeSite(t, issuer, []identity.PublicKey{roleKey}, true)
	for _, name := range []string{"canceled", "head", "assignment", "request", "csr", "signature", "path", "role", "issuer", "subject", "serial", "spki", "tbs", "usage", "expired", "future", "denied", "initial", "unauthorized", "scope", "point", "idp", "override", "reserved", "retired"} {
		t.Run(name, func(t *testing.T) {
			key := ec(t)
			switch name {
			case "role":
				key = role
			case "issuer":
				key = issuer
			}
			a, csr, leaf := f.request(t, key)
			ctx := t.Context()
			head := f.head
			switch name {
			case "canceled":
				canceled, cancel := context.WithCancel(ctx)
				cancel()
				ctx = canceled
			case "head":
				head.Number++
			case "assignment":
				a.Original.Assignment = registry.Assignment{}
			case "request":
				a.Original.RequestHash[0] ^= 1
			case "csr":
				a.Original.CSRHash[0] ^= 1
			case "signature":
				csr[len(csr)-1] ^= 1
				a.Original.CSRHash = sha256.Sum256(csr)
			case "path":
				a.Original.Path.Version[0] ^= 1
			case "subject":
				leaf.PublicKey = ec(t).Public()
			case "serial":
				a.Original.Serial = "33"
			case "spki":
				a.Original.SPKI = spki
			case "tbs":
				a.Original.TBSHash[0] = 1
			case "usage":
				leaf.KeyUsage = x509.KeyUsageKeyEncipherment
			case "expired":
				leaf.NotAfter = leaf.NotBefore.Add(time.Second)
			case "future":
				leaf.NotBefore = leaf.NotAfter.Add(-time.Second)
			case "denied":
				a.Current.Global.Issue = decision.Deny
			case "initial":
				a.Initial.Global.Issue = decision.Deny
			case "unauthorized":
				a.Facts.Authorized = false
			case "scope":
				a.Original.Publication[0] ^= 1
			case "point":
				leaf.CRLDistributionPoints = []string{"https://other.example/list"}
			case "override":
				leaf.ExtraExtensions = []pkix.Extension{{Id: []int{2, 5, 29, 31}, Value: []byte{48, 0}}}
			case "idp":
				leaf.ExtraExtensions = []pkix.Extension{{Id: []int{2, 5, 29, 28}, Value: []byte{48, 0}}}
			case "reserved":
				leaf.SerialNumber = new(big.Int).Lsh(big.NewInt(1), 128)
			case "retired":
				must(t, f.catalog.Retire(f.spec.Path.Generation))
			}
			result, err := f.catalog.IssueNative(ctx, f.g, f.store, head, a, csr, leaf)
			if err == nil || result.ID != uuid.Nil || len(result.Leaf) != 0 {
				t.Fatal("issued or reserved invalid request", err)
			}
			if _, err = f.store.ByIntent(registry.Native, a.Original.Intent, a.Original.Principal); !errors.Is(err, registry.ErrMissing) {
				t.Fatal("refusal consumed intent", err)
			}
		})
	}
}

func TestCatalogNativeConcurrent(t *testing.T) {
	f := openNativeSite(t, ec(t), []identity.PublicKey{}, true)
	a, csr, leaf := f.request(t, ec(t))
	leaf.SerialNumber = new(big.Int).Lsh(big.NewInt(1), 158)
	type outcome struct {
		result registry.Result
		err    error
	}
	start := make(chan struct{})
	done := make(chan outcome, 2)
	for range 2 {
		go func() {
			<-start
			result, err := f.catalog.IssueNative(t.Context(), f.g, f.store, f.head, a, csr, leaf)
			done <- outcome{result, err}
		}()
	}
	close(start)
	first, second := <-done, <-done
	if first.err != nil {
		first, second = second, first
	}
	must(t, first.err)
	if !errors.Is(second.err, registry.ErrConflict) || len(second.result.Leaf) != 0 {
		t.Fatal("duplicate signing attempt", second.err)
	}
	parsed, err := x509.ParseCertificate(first.result.Leaf)
	must(t, err)
	if parsed.SerialNumber.Cmp(leaf.SerialNumber) != 0 || !slices.Equal(parsed.CRLDistributionPoints, []string{testPoint}) || leaf.CRLDistributionPoints != nil {
		t.Fatal("serial or scoped publication mismatch")
	}
}

func TestCatalogNativeNoScope(t *testing.T) {
	f := openNativeSite(t, ec(t), []identity.PublicKey{}, false)
	a, csr, leaf := f.request(t, ec(t))
	leaf.CRLDistributionPoints = []string{testPoint}
	result, err := f.catalog.IssueNative(t.Context(), f.g, f.store, f.head, a, csr, leaf)
	if !errors.Is(err, registry.ErrConflict) || result.ID != uuid.Nil || len(result.Leaf) != 0 {
		t.Fatal("accepted a distribution point without an assigned scope", err)
	}
}
