// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/issuers"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
)

func TestIssuerPlanRetiredSeparation(t *testing.T) {
	f := planSetup(t)
	raw, err := os.ReadFile(f.files[1])
	checkPlan(t, err)
	cert, err := x509.ParseCertificate(raw)
	checkPlan(t, err)
	key, err := identity.ParseSPKI(cert.RawSubjectPublicKeyInfo)
	checkPlan(t, err)
	for _, state := range []string{"active", "retired"} {
		doc := f.doc(state, "retired")
		if state == "retired" {
			doc["issuerBindings"] = []planJSON{}
		}
		plan, err := ParseIssuerPlan(planBytes(t, doc), "ca.json", IssuerInputs{})
		checkPlan(t, err)
		if c, err := plan.Prepare(f.store, f.sources, []identity.PublicKey{key}, f.at); !errors.Is(err, issuers.ErrConflict) || c != nil {
			t.Fatal("reused a retired issuer key for another role")
		}
		if c, err := plan.Prepare(f.store, f.sources, nil, f.at); !errors.Is(err, ErrIssuerPlan) || c != nil {
			t.Fatal("missing role inventory")
		}
		if state != "retired" {
			continue
		}

		// At final withdrawal the registry still protects issuer material.
		// Two otherwise eligible service roles must remain distinct as well.
		roles := make([]identity.PublicKey, 2)
		for i := range roles {
			generated, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			checkPlan(t, err)
			spki, err := x509.MarshalPKIXPublicKey(generated.Public())
			checkPlan(t, err)
			roles[i], err = identity.ParseSPKI(spki)
			checkPlan(t, err)
			checkPlan(t, f.store.CheckNonCAKey(roles[i]))
		}
		closed, err := plan.Prepare(f.store, nil, roles, f.at)
		checkPlan(t, err)
		if _, _, err = closed.Ready(f.ca[0].Path.Generation, f.at); !errors.Is(err, issuers.ErrClosed) {
			t.Fatal("signer available after final withdrawal")
		}
		checkPlan(t, closed.Close())
		roles[1] = roles[0]
		if c, err := plan.Prepare(f.store, nil, roles, f.at); !errors.Is(err, issuers.ErrConflict) || c != nil {
			t.Fatal("accepted duplicate role material at final withdrawal")
		}
	}
}

func TestIssuerPlanContinuityAndScope(t *testing.T) {
	f := planSetup(t)
	roles := []identity.PublicKey{}
	doc := f.doc("active", "prepared")
	v := doc["issuers"].([]planJSON)[1]
	// A valid, registered scope cannot be borrowed from a different
	// generation without an explicit, verified handover.
	owner, err := f.store.CRLStatus(f.ca[0].CRLScope)
	checkPlan(t, err)
	if owner.Policy.Owner != f.ca[0].Path || owner.Policy.Owner.Generation == f.ca[1].Path.Generation {
		t.Fatal("expected a distinct owner for the registered scope")
	}
	v["crlScope"] = hex.EncodeToString(f.ca[0].CRLScope[:])
	foreign, err := ParseIssuerPlan(planBytes(t, doc), "ca.json", IssuerInputs{})
	checkPlan(t, err)
	if c, err := foreign.Prepare(f.store, f.sources, roles, f.at); !errors.Is(err, ErrIssuerPlan) || c != nil {
		t.Fatal("borrowed a different issuer's registered CRL scope")
	}
	unknown := sha256.Sum256([]byte("partition"))
	v["crlScope"] = hex.EncodeToString(unknown[:])
	plan, err := ParseIssuerPlan(planBytes(t, doc), "ca.json", IssuerInputs{})
	checkPlan(t, err)
	if c, err := plan.Prepare(f.store, f.sources, roles, f.at); !errors.Is(err, ErrIssuerPlan) || c != nil {
		t.Fatal("unregistered scope without continuity")
	}
	v["dnPolicy"] = planJSON{"mode": "continuity", "from": f.ca[0].Path.Generation}
	plan, err = ParseIssuerPlan(planBytes(t, doc), "ca.json", IssuerInputs{})
	checkPlan(t, err)
	c, err := plan.Prepare(f.store, f.sources, roles, f.at)
	checkPlan(t, err)
	checkPlan(t, c.Close())
	// A preparable source alone does not establish a valid continuity dossier.
	if c, _, err := plan.PrepareRevision(f.store, f.proposal(), f.sources, roles, f.at); err == nil || c != nil {
		t.Fatal("accepted unproved continuity")
	}
	delete(v, "crlScope")
	delete(v, "dnPolicy")
	plan, err = ParseIssuerPlan(planBytes(t, doc), "ca.json", IssuerInputs{})
	checkPlan(t, err)
	if c, _, err := plan.PrepareRevision(f.store, f.proposal(), f.sources, roles, f.at); err == nil || c != nil {
		t.Fatal("ignored registered scope")
	}
}

func TestIssuerPlanRecertifiedUnderOfflineRoot(t *testing.T) {
	f := planSetup(t)
	issuer, err := os.ReadFile(f.files[1])
	checkPlan(t, err)
	previous, err := x509.ParseCertificate(issuer)
	checkPlan(t, err)
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	checkPlan(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(987),
		Subject:      pkix.Name{CommonName: "offline root"},
		NotBefore:    f.at.Add(-time.Hour), NotAfter: f.at.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	raw, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, rootKey.Public(), rootKey)
	checkPlan(t, err)
	root, err := x509.ParseCertificate(raw)
	checkPlan(t, err)
	pin := sha256.Sum256(raw)
	checkPlan(t, f.store.PinAnchor(raw, pin, f.at))
	anchor := filepath.Join(t.TempDir(), "root.der")
	checkPlan(t, os.WriteFile(anchor, raw, 0600))
	tmpl.Subject = previous.Subject
	tmpl.SerialNumber = big.NewInt(988)
	tmpl.MaxPathLenZero = true
	sub, err := x509.CreateCertificate(rand.Reader, tmpl, root, previous.PublicKey, rootKey)
	checkPlan(t, err)
	old := f.ca[1].Path
	path, err := f.store.RegisterPath(old.Generation, f.ca[1].KeyRef, pin, [][]byte{sub}, f.at)
	checkPlan(t, err)
	f.ca[1].Path = path
	f.files[1] = anchor
	crl, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(2),
		ThisUpdate: f.at,
		NextUpdate: f.at.Add(30 * time.Minute),
	}, root, rootKey)
	checkPlan(t, err)
	// Only the two issuing sources are supplied to preparation.
	roles := []identity.PublicKey{}
	doc := f.doc("active", "prepared")
	doc["issuers"].([]planJSON)[1]["parentStatus"] = planJSON{"mode": "fresh", "maxAgeSeconds": 60}
	plan, err := ParseIssuerPlan(planBytes(t, doc), "ca.json", IssuerInputs{})
	checkPlan(t, err)
	if c, err := plan.Prepare(f.store, f.sources, roles, f.at); err == nil || c != nil {
		t.Fatal("accepted missing parent proof")
	}
	// The signed observation was admissible when recorded. Backdating
	// the request must not revive it after its freshness period elapsed.
	past := f.at.Add(-2 * time.Minute)
	oldCRL, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: past,
		NextUpdate: past.Add(30 * time.Minute),
	}, root, rootKey)
	checkPlan(t, err)
	checkPlan(t, f.store.RecordParent(path, oldCRL, past, 60))
	status, _, err := f.store.ParentStatus(path)
	checkPlan(t, err)
	if !status.Fresh(past) || status.Fresh(time.Now().UTC()) {
		t.Fatal("invalid freshness fixture")
	}
	if c, ref, err := plan.PrepareRevision(f.store, f.proposal(), f.sources, roles, past); !errors.Is(err, registry.ErrConflict) || c != nil || ref != (registry.Digest{}) {
		if c != nil {
			checkPlan(t, c.Close())
		}
		t.Fatalf("backdated proposal with stale parent status: %v", err)
	}
	checkPlan(t, f.store.RecordParent(path, crl, f.at, 60))
	stale, err := ParseIssuerPlan(planBytes(t, f.doc("active", "prepared")), "ca.json", IssuerInputs{})
	checkPlan(t, err)
	if c, err := stale.Prepare(f.store, f.sources, roles, f.at); err == nil || c != nil {
		t.Fatal("ignored freshness policy mismatch")
	}
	catalog, _, err := plan.PrepareRevision(f.store, f.proposal(), f.sources, roles, f.at)
	checkPlan(t, err)
	got, available, err := catalog.Ready(old.Generation, f.at)
	checkPlan(t, err)
	if !available || got != path || got.Version == old.Version {
		t.Fatal("wrong recertification")
	}
	later := f.at.Add(61 * time.Second)
	if _, available, err := catalog.Ready(old.Generation, later); available || err != nil {
		t.Fatal("expired observation still current")
	}
	if c, _, err := plan.PrepareRevision(f.store, f.proposal(), f.sources, roles, later); err == nil || c != nil {
		t.Fatal("stored stale proposal")
	}
	checkPlan(t, catalog.Close())
	if _, err = f.store.LoadPath(old); err != nil {
		t.Fatal("historical version lost")
	}
}

func TestIssuerPlanAnchorFiles(t *testing.T) {
	f := planSetup(t)
	valid, err := os.ReadFile(f.files[0])
	checkPlan(t, err)
	file := filepath.Join(t.TempDir(), "bundle")
	for _, raw := range [][]byte{
		nil, []byte("garbage"), []byte{0x30, 0x00},
		append([]byte("-----BEGIN CERTIFICATE-----\n"), valid...),
		append([]byte("unrelated\n"), valid...),
		append(valid, []byte("trailing")...),
	} {
		checkPlan(t, os.WriteFile(file, raw, 0600))
		if _, err = issuerCertificates(file); !errors.Is(err, ErrIssuerPlan) {
			t.Fatal("invalid certificate file accepted")
		}
	}
	doc := f.doc("active")
	doc["root"] = []string{f.files[0], f.files[0]}
	plan, err := ParseIssuerPlan(planBytes(t, doc), "ca.json", IssuerInputs{})
	checkPlan(t, err)
	if c, err := plan.Prepare(f.store, f.sources, []identity.PublicKey{}, f.at); err == nil || c != nil {
		t.Fatal("duplicate trust anchor")
	}
	foreign := f.doc("active")
	foreign["authority"].(planJSON)["authorityId"] = uuid.New()
	plan, err = ParseIssuerPlan(planBytes(t, foreign), "ca.json", IssuerInputs{})
	checkPlan(t, err)
	if c, _, err := plan.PrepareRevision(f.store, f.proposal(), f.sources, []identity.PublicKey{}, f.at); err == nil || c != nil {
		t.Fatal("foreign authority")
	}
}
