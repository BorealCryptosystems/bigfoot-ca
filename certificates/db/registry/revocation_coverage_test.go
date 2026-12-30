// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"github.com/google/uuid"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

func coverageBytes(t *testing.T, p *Proposal, rules coveragePolicies) []byte {
	t.Helper()
	raw, err := json.Marshal(rules)
	must(t, err)
	p.Policy, err = PolicyDocumentDigest(raw)
	must(t, err)
	return raw
}

func TestRevocationCoverageSubjects(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		d := selectionPair(t, engine)
		compositeName, err := composite.MLDSA44Ed25519.Name()
		must(t, err)
		for _, subject := range []decision.Profile{
			{Algorithm: decision.Algorithm{Name: "ECDSA", Curve: "P-256"}, Usage: x509.KeyUsageDigitalSignature},
			{Algorithm: decision.Algorithm{Name: compositeName}, Usage: x509.KeyUsageDigitalSignature},
			{Algorithm: decision.Algorithm{Name: "ML-KEM-768"}, Usage: x509.KeyUsageKeyEncipherment},
		} {
			t.Run(subject.Algorithm.Name, func(t *testing.T) {
				scope := decision.Scope{Generation: d.e1.path.Generation, Signer: d.q.Spec.Issuers[0].Profile,
					Subject: subject, Provisioner: "provisioner", Population: "vpn", Protocol: decision.ACME}
				row := decision.Policy{Scope: scope, Global: decision.Rights{Issue: decision.Allow}, CertificateSigning: decision.Permitted}
				if !policyNeedsRevocation(row, decision.Active, clock()) {
					t.Fatal("issuable profile omitted from coverage")
				}
				rules := coveragePolicies{Certificates: []decision.Policy{row}}
				check := func(wantLoss bool) {
					t.Helper()
					p := d.q
					raw := coverageBytes(t, &p, rules)
					err := d.s.run(false, func(tx transaction) error { return d.s.revocationCoverage(t.Context(), tx, p, raw, clock()) })
					var loss *RevocationCoverageError
					if wantLoss {
						if !errors.As(err, &loss) || len(loss.Losses) != 1 || loss.Losses[0].Scope != scope {
							t.Fatalf("missing coverage diagnostic: %v", err)
						}
					} else {
						must(t, err)
					}
				}
				check(true)
				grant := coverageGrant{Policy: decision.Policy{Scope: scope, Global: decision.Rights{Revoke: decision.Allow}}, Self: true}
				rules.Revocation = []coverageGrant{grant}
				check(subject.Algorithm.Name != "ECDSA")
				rules.Revocation[0].Token = true
				check(false)
				rules.Revocation[0].Policy.Scope.Population = "all"
				check(true)
				rules.Revocation[0].Policy.Scope = scope
				rules.Revocation[0].Policy.Global.Revoke = decision.Deny
				check(true)
			})
		}
	})
}

func TestRevocationCoverageHistoricalClosure(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		e := guardIssuer(t, s, f)
		ref := crlRegister(t, s, e, crlFirstURL)
		r, _ := crlIssue(t, s, e, ref, 18)
		profile, err := s.IssuedProfile(r.Issuance)
		must(t, err)
		p := revisionInput(f, e.path)
		p.Spec.Issuers[0].CRLScope = ref
		scope := decision.Scope{Generation: e.path.Generation, Signer: p.Spec.Issuers[0].Profile,
			Protocol: decision.ACME, Subject: profile, Provisioner: "provisioner", Population: "all"}
		grant := coverageGrant{Self: true, Token: true, Policy: decision.Policy{Scope: scope, Global: decision.Rights{Revoke: decision.Allow}}}
		check := func(rules coveragePolicies, at time.Time, wantLoss bool) {
			t.Helper()
			raw := coverageBytes(t, &p, rules)
			err := s.run(false, func(tx transaction) error { return s.revocationCoverage(t.Context(), tx, p, raw, at) })
			var lost *RevocationCoverageError
			if wantLoss {
				if !errors.As(err, &lost) {
					t.Fatalf("historical obligation ignored: %v", err)
				}
			} else {
				must(t, err)
			}
		}
		check(coveragePolicies{}, clock(), true)
		check(coveragePolicies{Revocation: []coverageGrant{grant}}, clock(), false)
		grant.Self = false
		check(coveragePolicies{Revocation: []coverageGrant{grant}}, clock(), false)
		grant.Self, grant.Token = true, false
		check(coveragePolicies{Revocation: []coverageGrant{grant}}, clock(), false)
		result, err := s.Receipt(r.Issuance)
		must(t, err)
		leaf, err := x509.ParseCertificate(result.Leaf)
		must(t, err)
		check(coveragePolicies{}, leaf.NotAfter, true)
		check(coveragePolicies{}, leaf.NotAfter.Add(time.Nanosecond), false)
		g := guardOpen(t, s)
		_, err = g.Revoke(t.Context(), s, crlRevokeGrant(t, s, r))
		must(t, err)
		check(coveragePolicies{}, clock(), false)
		retained, err := s.Receipt(r.Issuance)
		must(t, err)
		if sha256.Sum256(retained.Leaf) != sha256.Sum256(result.Leaf) {
			t.Fatal("coverage rewrote the issued result")
		}
	})
}

func TestRevocationCoverageActivationRecheck(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		e := guardIssuer(t, s, f)
		ref := crlRegister(t, s, e, crlFirstURL)
		g := guardOpen(t, s)
		publishForActivation(t, g, s, e, ref, Digest{})
		p := revisionInput(f, e.path)
		p.Spec.Issuers[0].CRLScope = ref
		raw := coverageBytes(t, &p, coveragePolicies{})
		input := activationInput(t, s, p, e)
		input.PolicyDocument = raw
		must(t, g.ValidateActivation(t.Context(), s, input))
		// Another operation finishes after inspection and before cutover.
		r, tbs := plan(t, e, 91, "coverage-race")
		r.Publication = ref
		id, err := s.Reserve(r)
		must(t, err)
		footprint := describeGuard(t, g, s, id, guardBinding(s))
		_, err = g.Commit(t.Context(), footprint, func() ([]byte, error) { return guardSign(e, tbs) })
		must(t, err)
		_, err = g.Activate(t.Context(), s, input)
		var loss *RevocationCoverageError
		if !errors.As(err, &loss) {
			t.Fatalf("cutover ignored concurrent obligation: %v", err)
		}
		verifyInitial(t, s)
	})
}

func TestRevocationCoverageImportedRestart(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		original := begin(t, engine)
		inventory := digest("coverage import")
		dir := filepath.Join(t.TempDir(), "conversion")
		site, err := BeginConversion(dir, engine, original.c.Site.KeyPlan, original.c.Site.Configuration, inventory, original.c.Site.Authority)
		must(t, err)
		original.c.Site = site
		config, err := Resume(dir, site, original.csr, original.prove)
		must(t, err)
		f := fixture{dir: dir, c: config, key: original.key, csr: original.csr}
		importer, err := OpenConversion(dir, config)
		must(t, err)
		e := primary(t, importer, f)
		ref := crlRegister(t, importer, e, crlFirstURL)
		r, tbs := plan(t, e, 87, "imported coverage")
		r.Publication = ref
		id := uuid.New()
		must(t, importer.Import(id, r, sign(t, e, tbs), clock()))
		must(t, importer.ImportList(ref, "0", nil))
		must(t, importer.SealConversion(inventory))
		must(t, importer.Close())
		s := f.open(t)
		p := revisionInput(f, e.path)
		p.Spec.Issuers[0].CRLScope = ref
		raw := coverageBytes(t, &p, coveragePolicies{})
		check := func() {
			t.Helper()
			err := s.run(false, func(tx transaction) error { return s.revocationCoverage(t.Context(), tx, p, raw, clock()) })
			var lost *RevocationCoverageError
			if !errors.As(err, &lost) || len(lost.Losses) != 1 || lost.Losses[0].Reason != "open-historical-obligation" {
				t.Fatalf("imported obligation lost: %v", err)
			}
		}
		check()
		before, err := s.Receipt(id)
		must(t, err)
		must(t, s.Close())
		s = f.open(t)
		check()
		after, err := s.Receipt(id)
		must(t, err)
		if sha256.Sum256(before.Leaf) != sha256.Sum256(after.Leaf) {
			t.Fatal("restart changed imported result")
		}
	})
}

func TestRevocationCoverageRAProof(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		d := selectionPair(t, engine)
		scope := decision.Scope{Generation: d.e1.path.Generation, Signer: d.q.Spec.Issuers[0].Profile,
			Subject:     decision.Profile{Algorithm: decision.Algorithm{Name: "ECDSA", Curve: "P-256"}, Usage: x509.KeyUsageDigitalSignature},
			Provisioner: "provisioner", Population: "all", Protocol: decision.Native}
		d.q.Spec.Bindings = []IssuerBinding{{Protocol: RA, Provisioner: scope.Provisioner, Fixed: scope.Generation}}
		row := decision.Policy{Scope: scope, Global: decision.Rights{Issue: decision.Allow}, CertificateSigning: decision.Permitted}
		rules := coveragePolicies{Certificates: []decision.Policy{row}, Revocation: []coverageGrant{{
			Policy: decision.Policy{Scope: scope, Global: decision.Rights{Revoke: decision.Allow}}, Self: true,
		}}}
		check := func() error {
			raw := coverageBytes(t, &d.q, rules)
			return d.s.run(false, func(tx transaction) error { return d.s.revocationCoverage(t.Context(), tx, d.q, raw, clock()) })
		}
		var loss *RevocationCoverageError
		if err := check(); !errors.As(err, &loss) {
			t.Fatalf("RA cannot use certificate-holder revocation: %v", err)
		}
		rules.Revocation[0].Token = true
		must(t, check())
	})
}
