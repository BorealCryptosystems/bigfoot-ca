// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/issuers"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

func checkPlan(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

type planFixture struct {
	at      time.Time
	dir     string
	cfg     registry.Config
	store   *registry.Store
	sources map[registry.Digest]issuers.Source
	ca      []registry.IssuerSpec
	files   []string
	keys    []string
}

func planSetup(t *testing.T) *planFixture {
	t.Helper()
	f := &planFixture{
		at:      time.Now().UTC().Truncate(time.Second),
		dir:     filepath.Join(t.TempDir(), "store"),
		sources: make(map[registry.Digest]issuers.Source),
	}
	t.Cleanup(func() {
		if f.store != nil {
			checkPlan(t, f.store.Close())
		}
	})
	for i, name := range []string{"east", "west"} {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		checkPlan(t, err)
		filename := filepath.Join(t.TempDir(), name+".key")
		pass := []byte(rand.Text())
		t.Cleanup(func() { clear(pass) })
		_, err = pemutil.Serialize(key, pemutil.WithPKCS8(true), pemutil.WithPassword(pass), pemutil.ToFile(filename, 0600))
		checkPlan(t, err)
		source := issuers.Local(decision.Algorithm{Name: "ECDSA", Curve: "P-256"}, filename, pass)
		f.keys = append(f.keys, filename)
		f.sources[source.Reference()] = source
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(int64(i + 1)), Subject: pkix.Name{CommonName: name},
			NotBefore: f.at.Add(-time.Hour), NotAfter: f.at.Add(time.Hour),
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
		checkPlan(t, err)
		cert, err := x509.ParseCertificate(der)
		checkPlan(t, err)
		if i == 0 {
			site, err := registry.Begin(f.dir, registry.Bolt, source.Reference(), sha256.Sum256([]byte("configuration")))
			checkPlan(t, err)
			csr, err := source.CreateCSR(cert.RawSubject, cert.RawSubjectPublicKeyInfo)
			checkPlan(t, err)
			f.cfg, err = registry.Resume(f.dir, site, csr, source.CheckPossession)
			checkPlan(t, err)
			f.store, err = registry.Open(f.dir, f.cfg)
			checkPlan(t, err)
		}
		caFile := filepath.Join(t.TempDir(), name+".crt")
		encoded := der
		if i == 0 {
			encoded = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		}
		checkPlan(t, os.WriteFile(caFile, encoded, 0600))
		f.files = append(f.files, caFile)
		digest := sha256.Sum256(der)
		checkPlan(t, f.store.PinAnchor(der, digest, f.at))
		path, err := f.store.RegisterPath(uuid.New(), source.Reference(), digest, nil, f.at)
		checkPlan(t, err)
		scope, err := f.store.RegisterCRLScope(registry.CRLScope{Owner: path, IDP: "https://example.test/crl/" + name})
		checkPlan(t, err)
		f.ca = append(f.ca, registry.IssuerSpec{
			Path: path, KeyRef: source.Reference(), CRLScope: scope, Profile: source.Algorithm(), State: decision.Active,
		})
	}
	return f
}

func (f *planFixture) proposal() registry.Proposal {
	return registry.Proposal{
		Authority: f.cfg.Site.Authority, Epoch: f.cfg.Epoch, Expected: f.cfg.Revision,
		Participants: []uuid.UUID{f.cfg.Site.Domain}, Policy: sha256.Sum256([]byte("policy")), Approval: sha256.Sum256([]byte("approval")),
	}
}

type planJSON map[string]any

func planBytes(t *testing.T, doc planJSON) []byte {
	t.Helper()
	data, err := json.Marshal(doc)
	checkPlan(t, err)
	return data
}

func (f *planFixture) doc(states ...string) planJSON {
	doc := planJSON{
		"root": f.files[0],
		"authority": planJSON{
			"authorityId": f.cfg.Site.Authority,
			"provisioners": []planJSON{
				{"type": "OIDC", "name": "workload", "clientID": "service"},
				{"type": "ACME", "name": "web"},
			},
		},
	}
	if len(states) == 0 {
		doc["key"] = f.keys[0]
		doc["crt"] = f.files[0]
		return doc
	}
	doc["root"] = f.files[:len(states)]
	var list []planJSON
	for i, state := range states {
		v := f.ca[i]
		list = append(list, planJSON{
			"generation": v.Path.Generation, "chain": hex.EncodeToString(v.Path.Chain[:]), "version": hex.EncodeToString(v.Path.Version[:]),
			"keyRef": hex.EncodeToString(v.KeyRef[:]), "crlScope": hex.EncodeToString(v.CRLScope[:]),
			"profile": planJSON{"name": "ECDSA", "curve": "P-256"}, "state": state,
			"parentStatus": planJSON{"mode": "recorded"}, "dnPolicy": planJSON{"mode": "distinct"},
		})
	}
	doc["issuers"] = list
	doc["issuerBindings"] = []planJSON{
		{"protocol": "native", "provisioner": "service", "fixed": f.ca[0].Path.Generation},
		{"protocol": "acme", "provisioner": "acme/web", "fixed": f.ca[0].Path.Generation},
	}
	return doc
}

func TestIssuerPlanSingleAndExplicit(t *testing.T) {
	f := planSetup(t)
	inputs := IssuerInputs{Primary: f.ca[0]}
	inputs.Primary.State = 0
	legacy, err := ParseIssuerPlan(planBytes(t, f.doc()), "ca.json", inputs)
	checkPlan(t, err)
	data := planBytes(t, f.doc("active"))
	explicit, err := ParseIssuerPlan(data, "ca.json", IssuerInputs{})
	checkPlan(t, err)
	if !reflect.DeepEqual(legacy.Spec(), explicit.Spec()) || len(legacy.Spec().Bindings) != 2 {
		t.Fatal("inconsistent normalization")
	}
	if _, err := ParseConfigurationBytes(data, "ca.json"); err == nil {
		t.Fatal("offline revision accepted by running service")
	}
	roles := []identity.PublicKey{}
	for _, plan := range []*IssuerPlan{legacy, explicit} {
		catalog, err := plan.Prepare(f.store, f.sources, roles, f.at)
		checkPlan(t, err)
		path, ready, err := catalog.Ready(f.ca[0].Path.Generation, f.at)
		checkPlan(t, err)
		if !ready || path != f.ca[0].Path {
			t.Fatal("issuer unavailable")
		}
		checkPlan(t, catalog.Close())
	}
	for _, field := range []string{"key", "crt", "kms", "root"} {
		doc := f.doc()
		switch field {
		case "key":
			doc[field] = f.keys[1]
		case "kms":
			doc[field] = planJSON{"type": "softkms"}
		default:
			doc[field] = f.files[1]
		}
		invalid, err := ParseIssuerPlan(planBytes(t, doc), "ca.json", inputs)
		checkPlan(t, err)
		if c, err := invalid.Prepare(f.store, f.sources, roles, f.at); c != nil || err == nil {
			t.Errorf("accepted mismatched %s", field)
		}
	}
}

func TestIssuerPlanOfflineRevision(t *testing.T) {
	f := planSetup(t)
	roles := []identity.PublicKey{}
	data := planBytes(t, f.doc("active", "prepared"))
	plan, err := ParseIssuerPlan(data, "ca.json", IssuerInputs{})
	checkPlan(t, err)
	before, err := f.store.CurrentRevision()
	checkPlan(t, err)
	proposal := f.proposal()
	catalog, ref, err := plan.PrepareRevision(f.store, proposal, f.sources, roles, f.at)
	checkPlan(t, err)
	if ref == (registry.Digest{}) {
		t.Fatal("missing revision digest")
	}
	for _, v := range f.ca {
		path, available, err := catalog.Ready(v.Path.Generation, f.at)
		checkPlan(t, err)
		if !available || path != v.Path {
			t.Fatal("unavailable candidate")
		}
	}
	for _, change := range []func(*registry.Proposal){
		func(p *registry.Proposal) { p.Authority = uuid.New() },
		func(p *registry.Proposal) { p.Expected++ },
		func(p *registry.Proposal) { p.Epoch++ },
		func(p *registry.Proposal) { p.Spec = plan.Spec() },
		func(p *registry.Proposal) { p.Participants = nil },
	} {
		invalid := f.proposal()
		change(&invalid)
		if c, d, err := plan.PrepareRevision(f.store, invalid, f.sources, roles, f.at); err == nil || c != nil || d != (registry.Digest{}) {
			t.Fatal("accepted ambiguous or stale proposal")
		}
	}
	if c, _, err := plan.PrepareRevision(f.store, proposal, nil, roles, f.at); c != nil || err == nil {
		t.Fatal("accepted unknown signers")
	}
	saved, err := os.ReadFile(f.keys[1])
	checkPlan(t, err)
	defer clear(saved)
	checkPlan(t, os.WriteFile(f.keys[1], []byte("not a private key"), 0600))
	if c, _, err := plan.PrepareRevision(f.store, proposal, f.sources, roles, f.at); c != nil || err == nil {
		t.Fatal("accepted unreadable second signer")
	}
	checkPlan(t, os.WriteFile(f.keys[1], saved, 0600))
	if _, ok, err := catalog.Ready(f.ca[0].Path.Generation, f.at); !ok || err != nil {
		t.Fatal("failed preparation damaged original catalog")
	}
	checkPlan(t, catalog.Close())
	checkPlan(t, f.store.Close())
	f.store, err = registry.Open(f.dir, f.cfg)
	checkPlan(t, err)
	stored, err := f.store.LoadProposal(ref)
	checkPlan(t, err)
	if !reflect.DeepEqual(stored.Spec, plan.Spec()) {
		t.Fatal("lost selection on restart")
	}
	after, err := f.store.CurrentRevision()
	checkPlan(t, err)
	if before != after {
		t.Fatal("preparation changed active revision")
	}
	reopened, again, err := plan.PrepareRevision(f.store, proposal, f.sources, roles, f.at)
	checkPlan(t, err)
	if again != ref {
		t.Fatal("non-idempotent preparation")
	}
	checkPlan(t, reopened.Close())
}

func TestIssuerPlanStatesAndBindings(t *testing.T) {
	f := planSetup(t)
	roles := []identity.PublicKey{}
	for _, state := range []string{"active", "prepared", "restricted", "revocation-only", "retired"} {
		t.Run(state, func(t *testing.T) {
			doc := f.doc("active", state)
			plan, err := ParseIssuerPlan(planBytes(t, doc), "ca.json", IssuerInputs{})
			checkPlan(t, err)
			catalog, err := plan.Prepare(f.store, f.sources, roles, f.at)
			checkPlan(t, err)
			_, _, err = catalog.Ready(f.ca[1].Path.Generation, f.at)
			if (state == "retired") != errors.Is(err, issuers.ErrClosed) {
				t.Fatal("unexpected signer availability")
			}
			if state != "retired" {
				checkPlan(t, err)
			}
			checkPlan(t, catalog.Close())
			b := doc["issuerBindings"].([]planJSON)[0]
			delete(b, "fixed")
			b["native"] = planJSON{"allowed": []uuid.UUID{f.ca[0].Path.Generation, f.ca[1].Path.Generation}, "default": f.ca[1].Path.Generation}
			if _, err := ParseIssuerPlan(planBytes(t, doc), "ca.json", IssuerInputs{}); !errors.Is(err, ErrIssuerPlan) {
				t.Fatal("OIDC accepted an issuer selector")
			}
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			checkPlan(t, err)
			doc["authority"].(planJSON)["provisioners"].([]planJSON)[0] = planJSON{
				"type": "JWK", "name": "workload", "id": "service",
				"key": jose.JSONWebKey{Key: key.Public(), KeyID: "service", Algorithm: "ES256", Use: "sig"},
			}
			plan, err = ParseIssuerPlan(planBytes(t, doc), "ca.json", IssuerInputs{})
			if state != "active" && state != "restricted" {
				if err == nil {
					t.Fatal("inactive generation assigned")
				}
				return
			}
			checkPlan(t, err)
			clone := plan.Spec()
			clone.Issuers[0].Path = registry.Path{}
			clone.Bindings[0].Allowed[0] = uuid.Nil
			clone.Bindings[1].Provisioner = ""
			if s := plan.Spec(); s.Issuers[0].Path != f.ca[0].Path || s.Bindings[0].Allowed[0] != f.ca[0].Path.Generation || s.Bindings[1].Provisioner == "" {
				t.Fatal("caller mutated selection")
			}
		})
	}
	doc := f.doc("retired")
	doc["issuerBindings"] = []planJSON{}
	last, err := ParseIssuerPlan(planBytes(t, doc), "ca.json", IssuerInputs{})
	checkPlan(t, err)
	closed, err := last.Prepare(f.store, nil, roles, f.at)
	checkPlan(t, err)
	if _, _, err = closed.Ready(f.ca[0].Path.Generation, f.at); !errors.Is(err, issuers.ErrClosed) {
		t.Fatal("signer on final withdrawal")
	}
	checkPlan(t, closed.Close())
	if c, _, err := last.PrepareRevision(f.store, f.proposal(), nil, roles, f.at); err == nil || c != nil {
		t.Fatal("premature retirement")
	}
}

func TestIssuerPlanMalformed(t *testing.T) {
	f := planSetup(t)
	valid := planBytes(t, f.doc("active"))
	for _, change := range [][2]string{
		{`"issuers":`, `"Issuers":`},
		{`"issuers":`, `"issuers":[],"issuers":`},
		{`"issuers":`, `"kms":{},"issuers":`},
		{`"issuers":`, `"key":"","issuers":`},
		{`"provisioners":`, `"x509Profile":"classic","provisioners":`},
		{`"state":"active"`, `"state":"unknown"`},
		{`"state":"active"`, `"state":"active","unused":false`},
		{`"state":"active"`, `"state":"active","st\u0061te":"active"`},
		{`"mode":"distinct"`, `"mode":"continuity"`},
		{`"mode":"recorded"`, `"mode":"fresh","maxAgeSeconds":0`},
		{`"mode":"recorded"`, `"mode":"recorded","maxAgeSeconds":1`},
		{`"name":"ECDSA"`, `"name":"RSA"`},
		{`"curve":"P-256"`, `"curve":"invalid"`},
		{`"protocol":"acme"`, `"protocol":"ra"`},
		{`"provisioner":"service"`, `"provisioner":"foreign"`},
		{`"generation":`, `"generation":null,"other":`},
		{`"chain":"`, `"chain":"F`},
		{`"version":"`, `"version":"F`},
		{`"keyRef":"`, `"keyRef":"F`},
		{`"crlScope":"`, `"crlScope":"F`},
		{`"fixed":`, `"native":{},"fixed":`},
	} {
		mutated := bytes.Replace(valid, []byte(change[0]), []byte(change[1]), 1)
		if bytes.Equal(mutated, valid) {
			t.Fatalf("unexercised input %q", change[0])
		}
		if _, err := ParseIssuerPlan(mutated, "ca.json", IssuerInputs{}); !errors.Is(err, ErrIssuerPlan) {
			t.Errorf("accepted %s", change[1])
		}
	}
	if _, err := ParseIssuerPlan(valid, "ca.json", IssuerInputs{Primary: f.ca[0]}); err == nil {
		t.Fatal("explicit selection overwritten")
	}
	one := planBytes(t, f.doc("active")["issuers"].([]planJSON)[0])
	tooMany := f.doc("active")
	tooMany["issuers"] = json.RawMessage("[" + strings.Repeat(string(one)+",", registry.MaxPlanIssuers) + string(one) + "]")
	if _, err := ParseIssuerPlan(planBytes(t, tooMany), "ca.json", IssuerInputs{}); err == nil {
		t.Fatal("issuer limit ignored")
	}
}

func TestIssuerPlanRejectsUnwiredAdapters(t *testing.T) {
	f := planSetup(t)
	original := planBytes(t, f.doc("active"))
	supported, err := ParseIssuerPlan(original, "ca.json", IssuerInputs{})
	checkPlan(t, err)
	cfg := new(Config)
	checkPlan(t, json.Unmarshal(original, cfg))
	cfg.Init()
	if !supported.checkBindings(cfg) {
		t.Fatal("supported OIDC binding rejected")
	}
	// Persist an otherwise valid plan. An old revision does not grandfather an
	// adapter that the running server cannot wire to its authenticated identity.
	proposal := f.proposal()
	proposal.Spec = supported.Spec()
	ref, err := f.store.PrepareRevision(proposal, f.at)
	checkPlan(t, err)
	checkPlan(t, f.store.Close())
	f.store, err = registry.Open(f.dir, f.cfg)
	checkPlan(t, err)
	stored, err := f.store.LoadProposal(ref)
	checkPlan(t, err)
	reopened := &IssuerPlan{spec: stored.Spec}
	if !reopened.checkBindings(cfg) {
		t.Fatal("supported stored binding rejected")
	}
	for _, kind := range []string{"AWS", "GCP", "Azure", "Nebula", "SSHPOP"} {
		t.Run(kind, func(t *testing.T) {
			doc := f.doc("active")
			doc["authority"].(planJSON)["provisioners"].([]planJSON)[0] = planJSON{
				"type": kind, "name": "workload", "id": "service",
			}
			raw := planBytes(t, doc)
			configured := new(Config)
			checkPlan(t, json.Unmarshal(raw, configured))
			configured.Init()
			if len(configured.AuthorityConfig.Provisioners) != 2 || configured.AuthorityConfig.Provisioners[0].GetID() != "service" {
				t.Fatal("fixture did not decode the named adapter")
			}
			// Exercise the actual binding gate, independently of JSON validation.
			if reopened.checkBindings(configured) {
				t.Fatal("stored binding accepted unwired adapter")
			}
			if _, err := ParseIssuerPlan(raw, "ca.json", IssuerInputs{}); !errors.Is(err, ErrIssuerPlan) {
				t.Fatalf("preparation accepted an unwired %s binding: %v", kind, err)
			}
		})
	}
}
