// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package conversion

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"math/big"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/google/uuid"
)

type migration struct {
	src      Source
	plan     Plan
	der, crl []byte
	prove    registry.PossessionCheck
}

func migrationInput(t *testing.T, engine registry.Engine) migration {
	t.Helper()
	return migrationNumber(t, engine, 3)
}

func migrationNumber(t *testing.T, engine registry.Engine, number int64) migration {
	t.Helper()
	const point = "https://ca.example/crl"
	at := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	sourceMust(t, err)
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "conversion issuer"},
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		NotBefore: at.Add(-24 * time.Hour), NotAfter: at.Add(48 * time.Hour),
	}
	raw, err := x509.CreateCertificate(rand.Reader, ca, ca, &key.PublicKey, key)
	sourceMust(t, err)
	ca, err = x509.ParseCertificate(raw)
	sourceMust(t, err)
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: ca.Subject}, key)
	sourceMust(t, err)
	subject, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	sourceMust(t, err)
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(25), Subject: pkix.Name{CommonName: "conversion.example"},
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
		NotBefore: at.Add(-time.Minute), NotAfter: at.Add(7 * time.Hour),
		CRLDistributionPoints: []string{point},
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, &subject.PublicKey, key)
	sourceMust(t, err)
	type fullName struct {
		Names []asn1.RawValue `asn1:"optional,tag:0"`
	}
	idp, err := asn1.Marshal(struct {
		Name fullName `asn1:"optional,tag:0"`
	}{
		Name: fullName{Names: []asn1.RawValue{{Class: 2, Tag: 6, Bytes: []byte(point)}}},
	})
	sourceMust(t, err)
	list := &x509.RevocationList{
		Number: big.NewInt(number), ThisUpdate: at.Add(time.Hour), NextUpdate: at.Add(2 * time.Hour),
		RevokedCertificateEntries: []x509.RevocationListEntry{{
			SerialNumber: leaf.SerialNumber, RevocationTime: at, ReasonCode: 1,
		}},
		ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 28}, Critical: true, Value: idp}},
	}
	var crl []byte
	var last *db.CertificateRevocationListInfo
	if number >= 0 {
		crl, err = x509.CreateRevocationList(rand.Reader, list, ca, key)
		sourceMust(t, err)
		last = &db.CertificateRevocationListInfo{DER: crl, Number: number, ExpiresAt: list.NextUpdate, Duration: time.Hour}
	}
	sourceMust(t, err)
	rev := &db.RevokedCertificateInfo{
		Serial: "25", ReasonCode: 1, RevokedAt: at, ExpiresAt: leaf.NotAfter, ProvisionerID: "p1",
	}
	src := sealedSource(t, engine, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}), der, rev, last)
	seal, err := Inspect(src)
	if err != nil {
		t.Fatal("initial inspection", err, seal.Unknown)
	}
	issuer := Issuer{
		Generation: uuid.New(), Chain: [][]byte{raw}, Anchor: sha256.Sum256(raw), At: at,
		KeyRef: sha256.Sum256(ca.RawSubjectPublicKeyInfo), IDP: point, Bound: "5",
	}
	path, err := issuer.Reference()
	sourceMust(t, err)
	plan := Plan{
		Inventory: seal.Digest, Authority: uuid.New(), CSR: csr, Issuers: []Issuer{issuer},
		Approval: sha256.Sum256([]byte("approved mapping")), Configuration: sha256.Sum256([]byte("target configuration")),
		Leaves: []LeafBinding{{
			ID: uuid.New(), Serial: "25", Fingerprint: sha256.Sum256(der), Path: path, At: at, Operation: registry.Issue,
			Principal: sha256.Sum256([]byte("owner")), Profile: sha256.Sum256([]byte("P256")),
			Evidence: sha256.Sum256([]byte("archived original request and exact path")),
		}},
	}
	prove := func(site registry.Site, spki, nonce []byte) error {
		if !bytes.Equal(spki, ca.RawSubjectPublicKeyInfo) || site.Authority != plan.Authority {
			return registry.ErrInvalid
		}
		sig, err := ecdsa.SignASN1(rand.Reader, key, nonce)
		if err != nil || !ecdsa.VerifyASN1(&key.PublicKey, nonce, sig) {
			return registry.ErrInvalid
		}
		return nil
	}
	return migration{src: src, plan: plan, der: der, crl: crl, prove: prove}
}

func TestOfflineConversion(t *testing.T) {
	for _, engine := range []registry.Engine{registry.Bolt, registry.BadgerV1, registry.BadgerV2} {
		t.Run(string(engine), func(t *testing.T) {
			m := migrationInput(t, engine)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			interrupted := filepath.Join(m.src.WorkDir, "abandoned")
			abort := func(site registry.Site, spki, challenge []byte) error {
				err := m.prove(site, spki, challenge)
				cancel()
				return err
			}
			if _, err := Convert(ctx, m.src, interrupted, m.plan, abort); !errors.Is(err, context.Canceled) {
				t.Fatal("expected interruption", err)
			}
			partial, err := registry.Published(interrupted)
			sourceMust(t, err)
			if _, err = registry.Open(interrupted, partial); err == nil {
				t.Fatal("partial conversion served")
			}
			if _, err = Convert(t.Context(), m.src, interrupted, m.plan, m.prove); err == nil {
				t.Fatal("interrupted target reused")
			}
			if !m.src.unchanged() {
				t.Fatal("source changed after interruption")
			}
			dir := filepath.Join(m.src.WorkDir, "converted")
			report, err := Convert(t.Context(), m.src, dir, m.plan, m.prove)
			if err != nil {
				t.Fatal(err, report.Unknown, report.Before.Unknown)
			}
			if report.Config.Site.Authority != m.plan.Authority || report.Before.Digest != report.After.Digest ||
				report.After.Leaves != 1 || report.After.Revocations != 1 || report.After.ListNumber != 3 || !m.src.unchanged() {
				t.Fatal("conversion inventory changed")
			}
			if _, err = registry.OpenConversion(dir, report.Config); err == nil {
				t.Fatal("old importer admitted")
			}
			stale := report.Config
			stale.Site.Source = registry.Digest{}
			if _, err = registry.Open(dir, stale); err == nil {
				t.Fatal("old writer admitted")
			}
			live, err := registry.Open(dir, report.Config)
			sourceMust(t, err)
			defer func() { sourceMust(t, live.Close()) }()
			r, err := live.Resolve("25", uuid.Nil)
			sourceMust(t, err)
			receipt, err := live.Receipt(r.ID)
			sourceMust(t, err)
			if !bytes.Equal(receipt.Leaf, m.der) || r.Request.Path != m.plan.Leaves[0].Path {
				t.Fatal("leaf or path changed")
			}
			key, err := identity.ParseSPKI(r.Request.SPKI)
			sourceMust(t, err)
			if live.CheckNonCAKey(key) != registry.ErrConflict {
				t.Fatal("prior compromise ignored")
			}
			h, err := live.CRLStatus(r.Request.Publication)
			sourceMust(t, err)
			next, err := h.NextNumber()
			sourceMust(t, err)
			if next != "6" || h.Sequence != 1 || h.Published.Number != "" || h.Phase != registry.CRLRepublishing {
				t.Fatal("consumption or publication changed", next, h.Phase)
			}
			archived, err := live.ImportedList(h.Scope)
			sourceMust(t, err)
			if !bytes.Equal(archived, m.crl) {
				t.Fatal("CRL changed")
			}
			if err = live.ImportList(h.Scope, "7", nil); err == nil {
				t.Fatal("historical write after cutover")
			}
			if _, err = live.PublishedCRL(h.Scope, m.plan.Issuers[0].At.Add(time.Hour)); err == nil {
				t.Fatal("published without proof")
			}
		})
	}
}

func TestConversionRefusals(t *testing.T) {
	m := migrationInput(t, registry.Bolt)
	for _, tc := range []struct {
		name   string
		change func(*migration)
	}{
		{"old-format", func(m *migration) { m.src.Format = "0.3.1" }},
		{"writers", func(m *migration) { m.src.Freeze = registry.Digest{} }},
		{"inventory", func(m *migration) { m.plan.Inventory[0] ^= 1 }},
		{"no-uuid", func(m *migration) { m.plan.Authority = uuid.Nil }},
		{"omission", func(m *migration) { m.plan.Leaves = nil }},
		{"wrong-path", func(m *migration) { m.plan.Leaves[0].Path.Chain[0] ^= 1 }},
		{"serial", func(m *migration) { m.plan.Leaves[0].Serial = "025" }},
		{"list-rollback", func(m *migration) { m.plan.Issuers[0].Bound = "2" }},
		{"issuer", func(m *migration) { m.plan.Issuers[0].Anchor[0] ^= 1 }},
		{"no-proof", func(m *migration) { m.plan.Approval = registry.Digest{} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := m
			v.plan.Leaves = append([]LeafBinding(nil), m.plan.Leaves...)
			v.plan.Issuers = append([]Issuer(nil), m.plan.Issuers...)
			tc.change(&v)
			dir := filepath.Join(m.src.WorkDir, tc.name)
			report, err := Convert(t.Context(), v.src, dir, v.plan, v.prove)
			if err == nil || report.Config.Site.Authority != uuid.Nil || len(report.Unknown) == 0 || !m.src.unchanged() {
				t.Fatal("invalid conversion accepted or source altered")
			}
			if c, err := registry.Published(dir); err == nil {
				if _, err = registry.Open(dir, c); err == nil {
					t.Fatal("unresolved target live")
				}
			}
		})
	}
}

func TestInitialListAndFrozenPlan(t *testing.T) {
	m := migrationNumber(t, registry.Bolt, 0)
	m.plan.Issuers[0].Bound = "0"
	dir := filepath.Join(m.src.WorkDir, "zero")
	prove := func(site registry.Site, spki, challenge []byte) error {
		m.plan.Issuers[0].Chain[0][0] ^= 1
		m.plan.Leaves[0].Serial = "26"
		return m.prove(site, spki, challenge)
	}
	report, err := Convert(t.Context(), m.src, dir, m.plan, prove)
	sourceMust(t, err)
	if !report.After.HasList || report.After.ListNumber != 0 || report.After.Leaves != 1 {
		t.Fatal("initial signed list lost")
	}
	live, err := registry.Open(dir, report.Config)
	sourceMust(t, err)
	defer func() { sourceMust(t, live.Close()) }()
	v, err := live.Resolve("25", uuid.Nil)
	sourceMust(t, err)
	h, err := live.CRLStatus(v.Request.Publication)
	sourceMust(t, err)
	n, err := h.NextNumber()
	sourceMust(t, err)
	if n != "1" {
		t.Fatal("initial counter lost")
	}
}

// Stop with complete, closed stores on both sides of the irreversible
// boundary. No driver, signing provider or filesystem operation is mocked.
func TestConversionCutover(t *testing.T) {
	for _, engine := range []registry.Engine{registry.Bolt, registry.BadgerV1, registry.BadgerV2} {
		t.Run(string(engine), func(t *testing.T) {
			m := migrationInput(t, engine)
			ctx := t.Context()
			staged := filepath.Join(m.src.WorkDir, "staged")
			var before importJob
			sourceMust(t, before.prepare(ctx, m.src, staged, m.plan, m.prove))
			if before.report.ACME == (registry.Digest{}) {
				t.Fatal("archive not staged")
			}
			cancelled, cancel := context.WithCancel(ctx)
			cancel()
			if err := before.validate(cancelled, m.src, staged, true); !errors.Is(err, context.Canceled) {
				t.Fatal("cancelled conversion crossed cutover", err)
			}
			if store, err := registry.Open(staged, before.config); err == nil {
				sourceMust(t, store.Close())
				t.Fatal("unsealed registry opened")
			}
			if !m.src.unchanged() {
				t.Fatal("interrupted conversion touched source")
			}
			// A surplus record is absent from the approved plan and all
			// planned rows still match. Independent target totals must fail.
			importer, err := registry.OpenConversion(staged, before.config)
			sourceMust(t, err)
			sourceMust(t, importer.ImportEvidence(registry.OperationArchive, sha256.Sum256([]byte("extra")), []byte(`{"state":"REJECTED"}`)))
			sourceMust(t, importer.Close())
			if err := before.validate(ctx, m.src, staged, true); !errors.Is(err, ErrUnresolved) {
				t.Fatal("extra evidence not rejected", err)
			}
			dir := filepath.Join(m.src.WorkDir, "fresh")
			var after importJob
			sourceMust(t, after.prepare(ctx, m.src, dir, m.plan, m.prove))
			sourceMust(t, after.validate(ctx, m.src, dir, true))
			if before.report.Before.Digest != after.report.After.Digest || !m.src.unchanged() {
				t.Fatal("frozen inventory changed")
			}
			// A competing owner prevents the acknowledgement read. The
			// original seal remains irreversible and no config is released.
			owner, err := registry.Open(dir, after.config)
			sourceMust(t, err)
			report, err := after.confirm(ctx, m.src, dir)
			sourceMust(t, owner.Close())
			if !errors.Is(err, registry.ErrUncertain) || !errors.Is(err, registry.ErrBusy) || report.Config.Site.Authority != uuid.Nil || len(report.Unknown) == 0 {
				t.Fatal("lost acknowledgement reported as success", err)
			}
			if old, err := registry.OpenConversion(dir, after.config); err == nil {
				sourceMust(t, old.Close())
				t.Fatal("sealed target allowed import")
			}
			if _, err := Convert(ctx, m.src, dir, m.plan, m.prove); !errors.Is(err, registry.ErrConflict) {
				t.Fatal("sealed target overwritten", err)
			}
			live, err := registry.Open(dir, after.config)
			sourceMust(t, err)
			totals, err := live.ImportedTotals()
			sourceMust(t, err)
			sourceMust(t, live.Close())
			if totals != (registry.ImportTotals{Leaves: 1, Revocations: 1, Inventories: 1}) || !m.src.unchanged() {
				t.Fatal("wrong destination counts")
			}
		})
	}
}

func TestConversionWithoutPriorList(t *testing.T) {
	for _, engine := range []registry.Engine{registry.Bolt, registry.BadgerV1, registry.BadgerV2} {
		t.Run(string(engine), func(t *testing.T) {
			m := migrationNumber(t, engine, -1)
			m.plan.Issuers[0].Bound = "0"
			dir := filepath.Join(m.src.WorkDir, "no-prior-list")
			report, err := Convert(t.Context(), m.src, dir, m.plan, m.prove)
			sourceMust(t, err)
			if report.After.HasList || report.After.Leaves != 1 {
				t.Fatal("invented prior CRL")
			}
			live, err := registry.Open(dir, report.Config)
			sourceMust(t, err)
			defer func() { sourceMust(t, live.Close()) }()
			v, err := live.Resolve("25", uuid.Nil)
			sourceMust(t, err)
			h, err := live.CRLStatus(v.Request.Publication)
			sourceMust(t, err)
			n, err := h.NextNumber()
			sourceMust(t, err)
			if n != "1" || h.Phase != registry.CRLRepublishing || h.Reserved != "" || h.Published.Number != "" {
				t.Fatal("wrong first publication state", h, n)
			}
			if _, err := live.PublishedCRL(h.Scope, m.plan.Issuers[0].At); err == nil {
				t.Fatal("missing list treated as published")
			}
		})
	}
}
