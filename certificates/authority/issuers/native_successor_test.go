// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package issuers

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func slhKey(t *testing.T) *slhdsa.PrivateKey {
	t.Helper()
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128f, slhdsa.Pure)
	must(t, err)
	key, err := slhdsa.GenerateKey(rand.Reader, profile)
	must(t, err)
	return key
}

func cycleCSR(t *testing.T, paired bool) ([]byte, *x509.CertificateRequest) {
	t.Helper()
	template := &x509.CertificateRequest{Subject: pkix.Name{CommonName: "native.example"}, DNSNames: []string{"native.example"}}
	var der []byte
	var err error
	if paired {
		key, e := composite.Generate(composite.MLDSA44Ed25519)
		must(t, e)
		der, err = composite.CreateCertificateRequest(template, key, limits())
	} else {
		der, err = composite.CreateSLHCertificateRequest(template, slhKey(t), limits())
	}
	must(t, err)
	req, err := casapi.ParseSignatureRequest(der, limits())
	must(t, err)
	parsed, err := req.SignatureProjection()
	must(t, err)
	return der, parsed
}

func (f *nativeSite) successor(t *testing.T, auth registry.Authorization, old registry.Result, replacement []byte) registry.Authorization {
	t.Helper()
	original, err := f.store.ByLeaf(old.Leaf)
	must(t, err)
	if original.ID != old.ID {
		t.Fatal("wrong predecessor")
	}
	profile, err := f.store.IssuedProfile(old.ID)
	must(t, err)
	cert, err := composite.ParseMixedCertificate(old.Leaf, limits())
	must(t, err)
	req := registry.Selection{
		Protocol: registry.Native, Provisioner: "test", Principal: original.Request.Principal,
		Intent: sha256.Sum256([]byte(uuid.NewString())), RequestHash: sha256.Sum256(append(bytes.Clone(old.Leaf), replacement...)),
	}
	op, proof, relation := registry.Renew, decision.Holder, decision.SameKey
	if replacement != nil {
		op, proof, relation = registry.Rekey, decision.HolderAndNewKey, decision.NewKey
		req.CSRHash = sha256.Sum256(replacement)
	}
	r := &auth.Original
	r.Intent = req.Intent
	r.RequestHash = req.RequestHash
	r.CSRHash = req.CSRHash
	r.Operation = op
	r.Previous = old.ID
	r.Proof = sha256.Sum256(old.Leaf)
	r.Assignment, err = f.g.AssignSuccessor(t.Context(), f.store, f.head, old.ID, op, req)
	must(t, err)
	auth.Facts.Previous = &decision.Predecessor{
		Subject: profile, Generation: original.Request.Path.Generation, Status: decision.Current,
		NotBefore: cert.NotBefore, NotAfter: cert.NotAfter, Key: decision.Clear,
		Relation: relation, Link: decision.NativeLink, Provisioner: "test",
	}
	auth.Facts.Intent = decision.Operation(op)
	auth.Facts.Proof = proof
	auth.Initial.Global = decision.Rights{Renew: decision.Allow, Rekey: decision.Allow}
	auth.Current = auth.Initial
	return auth
}

func TestCatalogNativeSuccessor(t *testing.T) {
	for _, name := range []string{"composite-issuer", "software-issuer", "slh-issuer"} {
		t.Run(name, func(t *testing.T) {
			paired := name == "slh-issuer"
			var source fixture
			if paired {
				source = single(t, slhKey(t))
			} else {
				source = pair(t, composite.MLDSA44Ed25519, name == "software-issuer")
			}
			f := openNativeFixture(t, source, []identity.PublicKey{}, true)
			issue := func(auth registry.Authorization, der []byte, tpl *x509.Certificate) registry.Result {
				t.Helper()
				out, err := f.catalog.IssueNative(t.Context(), f.g, f.store, f.head, auth, der, tpl)
				must(t, err)
				if out.ID == uuid.Nil || len(out.Leaf) == 0 {
					t.Fatal("missing receipt")
				}
				return out
			}
			der, csr := cycleCSR(t, paired)
			auth, _, leaf := f.authorized(t, der, csr)
			first := issue(auth, der, leaf)
			renewal := f.successor(t, auth, first, nil)
			renewed := issue(renewal, nil, leaf)
			changed, newCSR := cycleCSR(t, paired)
			next := *leaf
			next.PublicKey = newCSR.PublicKey
			rekey := f.successor(t, auth, renewed, changed)
			last := issue(rekey, changed, &next)
			for i, v := range []registry.Result{first, renewed, last} {
				stored, err := f.store.ByLeaf(v.Leaf)
				must(t, err)
				wanted := csr.RawSubjectPublicKeyInfo
				if i == 2 {
					wanted = newCSR.RawSubjectPublicKeyInfo
				}
				if !bytes.Equal(stored.Request.SPKI, wanted) || stored.Request.Path != f.spec.Path ||
					stored.Request.Previous != []uuid.UUID{uuid.Nil, first.ID, renewed.ID}[i] {
					t.Fatal("unexpected key, generation or predecessor", i)
				}
			}
			broken := bytes.Clone(last.Leaf)
			broken[len(broken)-1] ^= 1
			if _, err := f.store.ByLeaf(broken); !errors.Is(err, registry.ErrMissing) {
				t.Fatal("foreign DER found", err)
			}
			for _, invalid := range []string{"same-key", "missing-proof", "bad-signature", "wrong-profile", "stale-right", "wrong-issuer", "substituted-template"} {
				t.Run(invalid, func(t *testing.T) {
					raw, target := cycleCSR(t, paired)
					switch invalid {
					case "same-key":
						raw, target = changed, newCSR
					case "wrong-profile":
						raw, target = cycleCSR(t, !paired)
					case "bad-signature":
						raw[len(raw)-1] ^= 1
					}
					bad := f.successor(t, auth, last, raw)
					tpl := *leaf
					tpl.PublicKey = target.PublicKey
					switch invalid {
					case "missing-proof":
						bad.Facts.Proof = decision.Holder
					case "stale-right":
						bad.Current.Global.Rekey = decision.Deny
					case "wrong-issuer":
						bad.Original.Path.Generation = uuid.New()
					case "substituted-template":
						tpl.PublicKey = ec(t).Public()
					}
					out, err := f.catalog.IssueNative(t.Context(), f.g, f.store, f.head, bad, raw, &tpl)
					if err == nil || out.ID != uuid.Nil || len(out.Leaf) != 0 {
						t.Fatal("invalid successor reserved or signed", err)
					}
				})
			}
			ids, count, err := f.store.Entries(registry.ByPublication(f.spec.CRLScope), 0, 4)
			must(t, err)
			if len(ids) != 3 || count != 3 {
				t.Fatal("unexpected number of reservations", count)
			}
		})
	}
}
