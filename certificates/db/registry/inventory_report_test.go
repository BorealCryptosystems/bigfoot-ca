// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func inventoryHex(v Digest) string { return hex.EncodeToString(v[:]) }

func observedCertificate(t *testing.T, inv PublicInventory, id uuid.UUID, purpose string) PathObservation {
	t.Helper()
	item := inventoryItem(t, inv, id)
	var chain []InventoryCertificate
	for _, p := range inv.Paths {
		if p.Path == item.Path {
			chain = append(append([]InventoryCertificate{}, p.Certificates...), *item.Leaf)
		}
	}
	if len(chain) < 2 {
		t.Fatal("no issued chain")
	}
	c := &CertificateObservation{Issuance: id.String(), AnchorKeySHA256: inventoryHex(chain[0].Key)}
	for i := len(chain) - 1; i >= 0; i-- {
		c.ChainSHA256 = append(c.ChainSHA256, inventoryHex(chain[i].Fingerprint))
	}
	o := PathObservation{Use: "service-a", Purpose: purpose, ObservedAt: clock().Format(time.RFC3339),
		EvidenceSHA256: inventoryHex(digest(purpose + id.String())), Certificate: c}
	if purpose != "enrollment" {
		o.TLS = &TLSObservation{Version: 0x0304, CipherSuite: 0x1302, Group: 0x0202, PeerSignature: 0x0904}
	}
	return o
}

func inventoryReportFixture(t *testing.T, engine Engine) (fixture, *Store, InventoryObservations, Digest, uuid.UUID) {
	t.Helper()
	f := initFixture(t, engine)
	s := f.open(t)
	old := primary(t, s, f)
	next := crlSecond(t, s)
	issue := func(e issuer, serial uint64, label string) uuid.UUID {
		r, tbs := plan(t, e, serial, label)
		id, err := s.Reserve(r)
		must(t, err)
		must(t, s.Complete(id, sign(t, e, tbs), clock()))
		return id
	}
	first := issue(old, 90, "original")
	second := issue(next, 91, "replacement")
	unknown := issue(old, 92, "not observed")
	inv, err := s.Inventory(t.Context(), inventoryLimits())
	must(t, err)
	var retired Digest
	for _, path := range inv.Paths {
		if path.Path == old.path {
			retired = path.Certificates[0].Key
		}
	}
	obs := InventoryObservations{Schema: 1, Authority: f.c.Site.Authority.String(), Clients: []ObservedClient{
		{ID: "unknown-client"},
		{ID: "known-client", Observations: []PathObservation{
			observedCertificate(t, inv, first, "tls-server"),
			observedCertificate(t, inv, second, "tls-client"),
		}},
	}}
	return f, s, obs, retired, unknown
}

func TestInventoryReportDirectionsAndAlternatives(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f, s, obs, retiring, unknown := inventoryReportFixture(t, engine)
		got, err := s.InventoryReport(t.Context(), obs, []Digest{retiring}, clock(), inventoryLimits())
		must(t, err)
		if len(got.Clients) != 2 || len(got.Clients[0].Observations) != 0 || len(got.Unobserved) != 1 || got.Unobserved[0] != unknown ||
			len(got.Clients[1].Observations[0].Affected) != 1 || len(got.Clients[1].Alternatives) != 0 {
			t.Fatal("invented observation or crossed TLS directions")
		}
		alternative := clonePathObservation(obs.Clients[1].Observations[1])
		alternative.Purpose = "tls-server"
		alternative.EvidenceSHA256 = inventoryHex(digest("actual second server observation"))
		obs.Clients[1].Observations = append(obs.Clients[1].Observations, alternative)
		got, err = s.InventoryReport(t.Context(), obs, []Digest{retiring}, clock(), inventoryLimits())
		must(t, err)
		alts := got.Clients[1].Alternatives
		if len(alts) != 1 || alts[0].Purpose != "tls-server" || len(alts[0].Evidence) != 1 || alts[0].Evidence[0].EvidenceSHA256 != alternative.EvidenceSHA256 {
			t.Fatal("lost observed alternative", alts)
		}
		must(t, s.Close())
		before := snapshot(t, f.dir)
		offline, err := InspectInventoryReport(t.Context(), f.dir, f.c, obs, []Digest{retiring}, clock(), inventoryLimits())
		must(t, err)
		if !reflect.DeepEqual(got, offline) || before != snapshot(t, f.dir) {
			t.Fatal("offline assessment changed facts or files")
		}
	})
}

func TestInventoryReportRefusesForeignOrUnprovenPath(t *testing.T) {
	_, s, obs, retiring, _ := inventoryReportFixture(t, Bolt)
	for name, change := range map[string]func(*InventoryObservations){
		"authority": func(o *InventoryObservations) { o.Authority = uuid.NewString() },
		"issuance":  func(o *InventoryObservations) { o.Clients[1].Observations[0].Certificate.Issuance = uuid.NewString() },
		"available-not-selected-anchor": func(o *InventoryObservations) {
			o.Clients[1].Observations[0].Certificate.AnchorKeySHA256 = o.Clients[1].Observations[1].Certificate.AnchorKeySHA256
		},
		"foreign-generation-path": func(o *InventoryObservations) {
			original := o.Clients[1].Observations[0].Certificate
			other := o.Clients[1].Observations[1].Certificate
			original.AnchorKeySHA256 = other.AnchorKeySHA256
			original.ChainSHA256 = append(original.ChainSHA256[:1:1], other.ChainSHA256[1:]...)
		},
		"truncated": func(o *InventoryObservations) {
			o.Clients[1].Observations[0].Certificate.ChainSHA256 = o.Clients[1].Observations[0].Certificate.ChainSHA256[1:]
		},
		"future": func(o *InventoryObservations) {
			o.Clients[1].Observations[0].ObservedAt = clock().Add(time.Minute).Format(time.RFC3339)
		},
		"no-tls-evidence": func(o *InventoryObservations) { o.Clients[1].Observations[0].TLS = nil },
	} {
		t.Run(name, func(t *testing.T) {
			raw, err := json.Marshal(obs)
			must(t, err)
			var changed InventoryObservations
			must(t, json.Unmarshal(raw, &changed))
			change(&changed)
			got, err := s.InventoryReport(t.Context(), changed, []Digest{retiring}, clock(), inventoryLimits())
			if err == nil || !reflect.DeepEqual(got, InventoryReport{}) {
				t.Fatal("invalid observation produced a report")
			}
		})
	}
	if _, err := s.InventoryReport(t.Context(), obs, []Digest{digest("unknown key")}, clock(), inventoryLimits()); !errors.Is(err, ErrMissing) {
		t.Fatal("unknown retirement key appeared harmless", err)
	}
}

func TestInventoryObservationsStrictDecode(t *testing.T) {
	_, _, obs, _, _ := inventoryReportFixture(t, Bolt)
	// The wire format uses an empty array, never null, for an unknown client.
	obs.Clients[0].Observations = []PathObservation{}
	raw, err := json.Marshal(obs)
	must(t, err)
	got, err := ReadInventoryObservations(bytes.NewReader(raw), int64(len(raw)))
	must(t, err)
	if !reflect.DeepEqual(got, obs) {
		t.Fatal("observation changed during decoding")
	}
	for name, input := range map[string][]byte{
		"duplicate":     bytes.Replace(raw, []byte(`"schema":1`), []byte(`"schema":1,"schema":1`), 1),
		"unknown":       bytes.Replace(raw, []byte(`"schema":1`), []byte(`"schema":1,"extra":1`), 1),
		"case":          bytes.Replace(raw, []byte(`"schema":1`), []byte(`"Schema":1`), 1),
		"trailing":      append(append([]byte{}, raw...), []byte(` {}`)...),
		"null":          bytes.Replace(raw, []byte(`"observations":[]`), []byte(`"observations":null`), 1),
		"label-control": bytes.Replace(raw, []byte(`unknown-client`), []byte(`unknown\nclient`), 1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ReadInventoryObservations(bytes.NewReader(input), 1<<20); err == nil {
				t.Fatal("accepted malformed observation file")
			}
		})
	}
	if _, err := ReadInventoryObservations(bytes.NewReader(raw), int64(len(raw)-1)); err != ErrInventoryLimit {
		t.Fatal("missing byte limit", err)
	}
	if _, err := ReadInventoryObservations(strings.NewReader(`{}`), 16); !errors.Is(err, ErrInvalid) {
		t.Fatal("accepted incomplete document", err)
	}
}

func TestInventoryReportCRLAndEnrollment(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		e := primary(t, s, f)
		ref := crlRegister(t, s, e, crlFirstURL)
		r, _ := crlIssue(t, s, e, ref, 97)
		must(t, s.RecordRevocation(r))
		crlPublish(t, s, e, ref)
		inv, err := s.Inventory(t.Context(), inventoryLimits())
		must(t, err)
		enrollment := observedCertificate(t, inv, r.Issuance, "enrollment")
		var chain []string
		for i := len(inv.Paths[0].Certificates) - 1; i >= 0; i-- {
			chain = append(chain, inventoryHex(inv.Paths[0].Certificates[i].Fingerprint))
		}
		list := PathObservation{Use: "service-a", Purpose: "crl", ObservedAt: clock().Format(time.RFC3339),
			EvidenceSHA256: inventoryHex(digest("published CRL trace")), CRL: &CRLObservation{
				ScopeSHA256: inventoryHex(ref), DERSHA256: inventoryHex(inv.CRLs[0].Fingerprint),
				ChainSHA256: chain, AnchorKeySHA256: enrollment.Certificate.AnchorKeySHA256,
			}}
		obs := InventoryObservations{Schema: 1, Authority: f.c.Site.Authority.String(), Clients: []ObservedClient{
			{ID: "client", Observations: []PathObservation{enrollment, list}},
		}}
		retiring := inv.Paths[0].Certificates[0].Key
		got, err := s.InventoryReport(t.Context(), obs, []Digest{retiring}, clock(), inventoryLimits())
		must(t, err)
		items := got.Clients[0].Observations
		if len(items) != 2 || items[0].CRL != nil || items[1].CRL == nil || items[1].CRL.Covered != 1 || len(items[1].Affected) != 1 {
			t.Fatal("lost enrollment or CRL dependency")
		}
		requireStatus := func(at time.Time, observed, current InventoryTimeStatus) {
			t.Helper()
			report, err := s.InventoryReport(t.Context(), obs, nil, at, inventoryLimits())
			must(t, err)
			state := report.Clients[0].Observations[1].CRLStatus
			if state == nil || !state.DERCurrent || state.AtObservation != observed || state.AtReport != current {
				t.Fatal("incorrect observed/current CRL validity", state)
			}
		}
		requireStatus(clock(), InventoryTimeWithin, InventoryTimeWithin)
		requireStatus(inv.CRLs[0].NextUpdate, InventoryTimeWithin, InventoryTimeAfter)
		obs.Clients[0].Observations[1].ObservedAt = inv.CRLs[0].ThisUpdate.Add(-time.Second).Format(time.RFC3339)
		requireStatus(clock(), InventoryTimeBefore, InventoryTimeWithin)
		obs.Clients[0].Observations[1].ObservedAt = clock().Format(time.RFC3339)
		// A later real publication does not invalidate an older declared
		// observation. Its DER is now unconfirmed by the current snapshot.
		crlPublish(t, s, e, ref)
		historical, err := s.InventoryReport(t.Context(), obs, []Digest{retiring}, clock(), inventoryLimits())
		must(t, err)
		old := historical.Clients[0].Observations[1]
		if old.CRLStatus == nil || old.CRLStatus.DERCurrent || old.CRLStatus.AtReport != InventoryTimeUnknown || len(old.Affected) != 1 {
			t.Fatal("historical CRL discarded or promoted to current proof")
		}
		obs.Clients[0].Observations[1].CRL.ScopeSHA256 = inventoryHex(digest("foreign scope"))
		if _, err := s.InventoryReport(t.Context(), obs, []Digest{retiring}, clock(), inventoryLimits()); !errors.Is(err, ErrMissing) {
			t.Fatal("foreign scope accepted", err)
		}
	})
}

func TestInventoryReportAlternativePathForOriginalLeaf(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		e := primary(t, s, f)
		ref := crlRegister(t, s, e, crlFirstURL)
		r, tbs := plan(t, e, 101, "original leaf")
		r.Publication = ref
		id, err := s.Reserve(r)
		must(t, err)
		leaf := sign(t, e, tbs)
		must(t, s.Complete(id, leaf, clock()))
		root := ca(t, "New offline root", newKey(t), nil, 201)
		recertified := ca(t, e.cert.Subject.CommonName, e.key, &root, 202)
		pin := sha256.Sum256(root.cert.Raw)
		must(t, s.PinAnchor(root.cert.Raw, pin, clock()))
		alternative, err := s.RegisterPath(e.path.Generation, f.c.Site.KeyPlan, pin, [][]byte{recertified.cert.Raw}, clock())
		must(t, err)
		chain, err := s.LoadPath(alternative)
		must(t, err)
		// The real verifier accepts the exact original leaf under the new
		// issuer certificate and anchor; no second leaf is signed.
		must(t, verifyResult(r, chain, leaf, clock()))
		inv, err := s.Inventory(t.Context(), inventoryLimits())
		must(t, err)
		original := observedCertificate(t, inv, id, "tls-server")
		other := clonePathObservation(original)
		other.EvidenceSHA256 = inventoryHex(digest("new path trace for original leaf"))
		other.Certificate.ChainSHA256 = []string{inventoryHex(sha256.Sum256(leaf))}
		for i := len(chain.DER) - 1; i >= 0; i-- {
			other.Certificate.ChainSHA256 = append(other.Certificate.ChainSHA256, inventoryHex(sha256.Sum256(chain.DER[i])))
		}
		rootFact, err := inventoryCertificate(root.cert.Raw)
		must(t, err)
		other.Certificate.AnchorKeySHA256 = inventoryHex(rootFact.Key)
		retiring, err := inventoryDigest(original.Certificate.AnchorKeySHA256)
		must(t, err)
		obs := InventoryObservations{Schema: 1, Authority: f.c.Site.Authority.String(), Clients: []ObservedClient{
			{ID: "client", Observations: []PathObservation{original, other}},
		}}
		report, err := s.InventoryReport(t.Context(), obs, []Digest{retiring}, clock(), inventoryLimits())
		must(t, err)
		got := report.Clients[0]
		if len(got.Observations[0].Affected) != 1 || len(got.Observations[1].Affected) != 0 ||
			len(got.Alternatives) != 1 || len(got.Alternatives[0].Evidence) != 1 || len(report.Inventory.Issuances) != 1 ||
			got.Observations[1].SelectedPath != alternative {
			t.Fatal("lost alternate trust path or invented a second issuance")
		}
		must(t, s.RecordRevocation(RevocationRequest{Authority: f.c.Site.Authority, Epoch: f.c.Epoch,
			Revision: f.c.Revision, Issuance: id, Reason: 3, At: clock(), Actor: digest("operator"), Proof: digest("decision")}))
		listDER := crlPublish(t, s, e, ref)
		list, err := x509.ParseRevocationList(listDER)
		must(t, err)
		must(t, list.CheckSignatureFrom(recertified.cert))
		var readings []PathObservation
		for _, source := range []PathObservation{original, other} {
			readings = append(readings, PathObservation{Use: source.Use, Purpose: "crl", ObservedAt: source.ObservedAt,
				EvidenceSHA256: inventoryHex(digest("crl-" + source.EvidenceSHA256)), CRL: &CRLObservation{
					ScopeSHA256: inventoryHex(ref), DERSHA256: inventoryHex(sha256.Sum256(listDER)),
					ChainSHA256: source.Certificate.ChainSHA256[1:], AnchorKeySHA256: source.Certificate.AnchorKeySHA256,
				}})
		}
		obs.Clients[0].Observations = readings
		report, err = s.InventoryReport(t.Context(), obs, []Digest{retiring}, clock(), inventoryLimits())
		must(t, err)
		got = report.Clients[0]
		if len(got.Observations[0].Affected) != 1 || len(got.Observations[1].Affected) != 0 ||
			got.Observations[1].SelectedPath != alternative || len(got.Alternatives) != 1 {
			t.Fatal("lost CRL alternative path after recertification")
		}
	})
}
