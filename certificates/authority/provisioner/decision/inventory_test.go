// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package decision

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"math/big"
	"net"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func inventorySample(t *testing.T) (InventoryRow, InventoryRow, time.Time) {
	t.Helper()
	return inventoryNamedSample(t, "Service")
}

func inventoryNamedSample(t *testing.T, cn string) (InventoryRow, InventoryRow, time.Time) {
	t.Helper()
	issuer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := exampleFacts()
	parent := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Issuer"},
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		NotBefore: f.Now.AddDate(-1, 0, 0), NotAfter: f.Now.AddDate(5, 0, 0),
	}
	der, err := x509.CreateCertificate(rand.Reader, parent, parent, &issuer.PublicKey, issuer)
	if err != nil {
		t.Fatal(err)
	}
	parent, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	generation := uuid.UUID(f.Generation).String()
	first := func(serial int64) InventoryRow {
		leaf := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn},
			NotBefore: f.NotBefore, NotAfter: f.NotAfter,
			KeyUsage:       x509.KeyUsageDigitalSignature,
			ExtKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			DNSNames:       []string{"Service.Example"},
			EmailAddresses: []string{"Owner@Example.TEST"},
			IPAddresses:    []net.IP{net.ParseIP("2001:db8::1")},
			URIs:           []*url.URL{{Scheme: "https", Host: "Service.Example", Path: "/Case"}},
		}
		der, err := x509.CreateCertificate(rand.Reader, leaf, parent, &key.PublicKey, issuer)
		if err != nil {
			t.Fatal(err)
		}
		signed, err := x509.ParseCertificate(der)
		if err != nil || signed.CheckSignatureFrom(parent) != nil {
			t.Fatal("unverified leaf")
		}
		return InventoryRow{
			Authority: "first", Group: f.Group, GroupName: "alpha", Origin: "original", OriginName: "A",
			ReturnOrigin: "remedy", ReturnOriginName: "B",
			Subject: f.Subject, Signer: f.Signer, Generation: generation,
			Protocol: "native", Provisioner: "auth", Issuer: "CA", Path: "public",
			DER: der, Rules: exampleRules(f), IssuedAt: f.Now,
		}
	}
	return first(11), first(12), f.Now
}

func thumb(row InventoryRow) string {
	d := sha256.Sum256(row.DER)
	return hex.EncodeToString(d[:])
}

func TestPopulationFilters(t *testing.T) {
	a, b, at := inventorySample(t)
	for _, test := range []struct {
		expr string
		want bool
	}{
		{`group = "alpha" AND (bits >= 2048 OR family = "ECDSA") AND NOT status = "revoked"`, true},
		{`group = "applications" AND origin = "A" AND returnOrigin = "remedy"`, true},
		{`serial = "CA:11" AND thumbprint = "` + thumb(a) + `"`, true},
		{`serial = "` + a.Generation + `:11"`, true},
		{`group = "alpha" AND serial = "CA:12"`, false},
		{`cn = "Service" AND subject = "CN=Service" AND dns = "service.example."`, true},
		{`ip = "2001:0db8::1" AND uri = "https://service.example/Case"`, true},
		{`uri = "https://service.example/case"`, false},
		{`email = "Owner@example.test" AND ku = "digitalSignature" AND eku = "serverAuth"`, true},
		{`email = "owner@example.test"`, false},
		{`policy = "1.2.3"`, false},
		{`expires >= "2027-01-01T00:00:00Z" AND issued = "2026-01-01T01:00:00+01:00"`, true},
		{`notBefore < "2026-01-01T00:00:00Z" AND remainingSeconds > 60`, true},
		{`profile = "ECDSA-P256" AND curve = "P-256" AND signature = "ECDSA-SHA256" AND hash = "SHA-256"`, true},
		{`NOT bits >= 2048`, false},
		{`NOT component = "ML-DSA-65"`, false},
		{`NOT (policy = "1.2.3" OR issuer = "other")`, false},
		{`issuer = "CA" OR authority = "other" AND provisioner = "wrong"`, true},
		{`protocol = "native" AND path = "public" AND conforms = "true"`, true},
	} {
		t.Run(test.expr, func(t *testing.T) {
			m, err := CompileSelection(SelectionFilter{Expression: test.expr}, at)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := m.Match(a); err != nil || got != test.want {
				t.Fatalf("got %v, %v", got, err)
			}
		})
	}
	m, err := CompileSelection(SelectionFilter{Thumbprint: thumb(a)}, at)
	if err != nil {
		t.Fatal(err)
	}
	for i, row := range []InventoryRow{a, a, b} {
		got, err := m.Match(row)
		if err != nil || got != (i == 0) {
			t.Fatalf("member %d", i)
		}
	}
	report, err := m.Finish()
	if err != nil || report.Matched != 1 {
		t.Fatal(report, err)
	}
	b.Authority = "another"
	if _, err := m.Match(b); err == nil {
		t.Fatal("mixed authorities")
	}
	if _, err := m.Finish(); err == nil {
		t.Fatal("partial selection after error")
	}
}

func TestPopulationCSV(t *testing.T) {
	a, b, at := inventorySample(t)
	unknownPrint := strings.Repeat("b", 64)
	q := SelectionFilter{CSV: "thumbprint\r\n" + thumb(a) + "\n" + thumb(b) + "\n" + strings.ToUpper(thumb(a)) + "\n"}
	check := func(csv SelectionFilter, invalid bool) {
		t.Helper()
		m, err := CompileSelection(csv, at)
		if err != nil {
			t.Fatal(err)
		}
		for _, row := range []InventoryRow{b, a} {
			if got, err := m.Match(row); err != nil || !got {
				t.Fatal(err)
			}
		}
		report, err := m.Finish()
		if (err != nil) != invalid || report.Matched != 2 || !slices.Equal(report.Duplicates, []string{thumb(a)}) {
			t.Fatal(report, err)
		}
		if invalid && (!slices.Equal(report.InvalidLines, []int{5, 7}) || !slices.Equal(report.Unknown, []string{unknownPrint})) {
			t.Fatal(report)
		}
	}
	check(q, false)
	q.CSV += "invalid\n" + unknownPrint + "\n" + thumb(a) + ",x\n"
	check(q, true)
	key, err := readEntry(a, at)
	if err != nil {
		t.Fatal(err)
	}
	m, err := CompileSelection(SelectionFilter{Thumbprint: key.key}, at)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := m.Match(a); got || err != nil {
		t.Fatal("key selected as leaf")
	}
	if _, err := m.Finish(); err == nil {
		t.Fatal("unknown thumbprint ignored")
	}
}

func TestPopulationFilterInvalid(t *testing.T) {
	at := exampleFacts().Now
	for _, s := range []string{
		`serial = "11"`, `serial = "CA:0"`, `bits > "2048"`, `bits > 1e6`,
		`group == "a"`, `group = "a" OR`, `group = "a" trailing`, `unknown = "x"`,
		`status = "ok"`, `ku = "bad"`, `NOT`, `expires > "2026-01-01"`,
		`remainingSeconds >= 999999999999999999999`, `group = null`,
		strings.Repeat("NOT ", 26) + `group = "x"`,
		strings.Repeat(`group = "x" AND `, 100) + `group = "x"`,
	} {
		if _, err := CompileSelection(SelectionFilter{Expression: s}, at); err == nil {
			t.Fatalf("accepted %s", s)
		}
	}
	for _, q := range []SelectionFilter{{}, {CSV: "thumbprint\n"}, {CSV: "\""}, {Thumbprint: "x"}, {Expression: `group = "a"`, CSV: "a"}} {
		if _, err := CompileSelection(q, at); err == nil {
			t.Fatal(q)
		}
	}
}

func TestPopulationExposure(t *testing.T) {
	a, b, at := inventorySample(t)
	f := exampleFacts()
	key := exampleRestriction(f)
	key.State = Watch
	key.AllowException = false
	chain := key
	chain.ID = "path"
	chain.Roles = []CryptoRole{IssuerKey, CertificateSignature, TrustAnchor, CRLSignature, ChainSignature}
	for _, row := range []*InventoryRow{&a, &b} {
		row.Rules.Restrictions = []Restriction{key, chain}
		row.CRLIdentifier = "list"
		row.Uses = []CryptoUse{{Role: TrustAnchor, Algorithm: row.Signer}, {Role: CRLSignature, Algorithm: row.Signer}, {Role: ChainSignature, Algorithm: row.Signer}}
	}
	b.Revoked = true
	report := NewExposureReport(at)
	for _, row := range []InventoryRow{a, b, a} {
		if err := report.Add(row); err != nil {
			t.Fatal(err)
		}
	}
	s := report.Result(true)
	if !s.Complete || s.Total != 2 || s.Exposed != 2 || s.ValidExposed != 1 || s.DistinctKeys != 1 || s.DistinctIssuers != 1 || s.DistinctCRLs != 1 ||
		s.ByCause["legacy"] != 2 || s.ByCause["path"] != 2 || s.ByStatus["revoked"] != 1 || !s.Indeterminate || !s.CurrentUntil.Equal(f.NotAfter) {
		t.Fatal(s)
	}
	s.ByCause["legacy"] = 999
	page, err := report.Page(0, 1)
	if err != nil || len(page) != 1 || page[0].Thumbprint != thumb(a) || len(page[0].Roles) != 6 {
		t.Fatal(err, page)
	}
	page[0].Reasons[0] = "changed"
	second, err := report.Page(1, 1)
	if err != nil || len(second) != 1 || second[0].Thumbprint != thumb(b) {
		t.Fatal(err, second)
	}
	all, err := report.Page(0, 10)
	if err != nil || all[0].Reasons[0] != "legacy" || report.Result(true).ByCause["legacy"] != 2 {
		t.Fatal("leaked mutable results")
	}
	if partial := report.Result(false); partial.Complete || !partial.Indeterminate || !partial.CurrentUntil.IsZero() {
		t.Fatal(partial)
	}
	if _, err := report.Page(0, 1001); err == nil {
		t.Fatal("unbounded page")
	}
	a.Authority = "another"
	if report.Add(a) == nil || report.Result(true).Complete {
		t.Fatal("cross-authority aggregation")
	}
}

func TestPopulationExemptionVisible(t *testing.T) {
	row, _, at := inventorySample(t)
	f := exampleFacts()
	row.Rules.Restrictions = []Restriction{exampleRestriction(f)}
	row.Rules.Exceptions = []Exemption{exampleExemption(f)}
	m, err := CompileSelection(SelectionFilter{Expression: `restriction = "legacy" AND exception = "temporary"`}, at)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := m.Match(row); !ok || err != nil {
		t.Fatal("exception concealed exposure")
	}
	row.Incomplete = true
	r := NewExposureReport(at)
	if err := r.Add(row); err != nil {
		t.Fatal(err)
	}
	d := r.Result(true)
	if d.Complete || d.Uncertain != 1 || d.Exposed != 1 || !d.Indeterminate {
		t.Fatal(d)
	}
}

func TestPopulationProjectionAndAudit(t *testing.T) {
	f := exampleFacts()
	p := exampleRules(f)
	w := &p.Policy.Windows[0]
	w.MaxSeconds = 3600
	w.End = f.Now.AddDate(0, 0, 30)
	r := exampleRestriction(f)
	r.AllowException = false
	r.State = Watch
	p.Restrictions = []Restriction{r}
	report := NewExposureReport(f.Now)
	if err := report.ObserveGroup(f.Group, p); err != nil {
		t.Fatal(err)
	}
	d := report.Result(true)
	if d.Indeterminate || !d.FutureUntil.Equal(w.End.Add(time.Hour)) {
		t.Fatal(d)
	}
	r.State = Prohibit
	p.Restrictions = []Restriction{r}
	audit := AuditPopulation(p, f.Now, nil)
	if len(audit) != 4 || audit[0].Code != "PROFILE_PROHIBITED" || audit[1].Code != "NO_ALLOWED_PROFILE" {
		t.Fatal(audit)
	}
	if got := AuditPopulation(p, f.Now, []string{}); len(got) == 0 || got[0].Code != "ISSUER_UNAVAILABLE" {
		t.Fatal(got)
	}
}

func TestPopulationProjectionWithExemption(t *testing.T) {
	f := exampleFacts()
	rules := exampleRules(f)
	rules.Restrictions = []Restriction{exampleRestriction(f)}
	g := exampleExemption(f)
	g.Deadline = g.End.Add(time.Hour)
	rules.Exceptions = []Exemption{g}
	report := NewExposureReport(f.Now)
	if err := report.ObserveGroup(f.Group, rules); err != nil {
		t.Fatal(err)
	}
	if s := report.Result(true); s.Indeterminate || !s.FutureUntil.Equal(g.Deadline) {
		t.Fatal(s)
	}
	report = NewExposureReport(g.End)
	if err := report.ObserveGroup(f.Group, rules); err != nil {
		t.Fatal(err)
	}
	if s := report.Result(true); s.Indeterminate || !s.FutureUntil.IsZero() {
		t.Fatal(s)
	}
}

func TestPopulationProfileExposurePages(t *testing.T) {
	a, b, at := inventorySample(t)
	for _, test := range []struct {
		name  string
		valid bool
	}{
		{"ECDSA-P256", true}, {"ECDSA-P-256", true}, {"ML-DSA-44", true}, {"RSA-2048", true},
		{"ECDSA", false}, {"RSA-02048", false}, {"RSA", false}, {"ML-DSA", false},
	} {
		if _, err := ParsePopulationAlgorithm(test.name); (err == nil) != test.valid {
			t.Fatal(test.name, err)
		}
	}
	if _, err := NewProfileExposureReport(at, Algorithm{}); err == nil {
		t.Fatal("accepted empty focus")
	}
	r, err := NewProfileExposureReport(at, a.Subject)
	if err != nil {
		t.Fatal(err)
	}
	if r.RetainPage(-1, 1) == nil || r.RetainPage(1, 1001) == nil {
		t.Fatal("invalid bounds")
	}
	if err := r.RetainPage(1, 1); err != nil {
		t.Fatal(err)
	}
	for _, row := range []InventoryRow{a, b, b} {
		if err := r.Add(row); err != nil {
			t.Fatal(err)
		}
	}
	if r.RetainPage(0, 0) == nil {
		t.Fatal("allowed resetting a running scan")
	}
	if _, err := r.Page(0, 1); err == nil {
		t.Fatal("returned an uncaptured page")
	}
	if s := r.Result(true); s.Total != 2 || s.Exposed != 2 || s.Rows != 2 || len(r.rows) != 1 || !s.Indeterminate {
		t.Fatal(s)
	}
	if p, err := r.Page(1, 1); err != nil || len(p) != 1 || p[0].Thumbprint != thumb(b) {
		t.Fatal(err, p)
	}
	summary, err := NewProfileExposureReport(at, a.Subject)
	if err != nil {
		t.Fatal(err)
	}
	if err := summary.RetainPage(0, 0); err != nil {
		t.Fatal(err)
	}
	if err := summary.Add(a); err != nil {
		t.Fatal(err)
	}
	if s := summary.Result(true); s.Rows != 1 || len(summary.rows) != 0 {
		t.Fatal(s)
	}
	a.Uses = []CryptoUse{{Role: CRLSignature, Algorithm: a.Signer}}
	if d, err := a.LifetimeSeconds(at); err != nil || d <= 0 {
		t.Fatal(d, err)
	}
	m, err := CompileSelection(SelectionFilter{Expression: `conforms = "true"`}, at)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := m.Match(a); err != nil || !ok {
		t.Fatal("published CRL changed the leaf decision", err)
	}
}

func TestPopulationInventoryIdentities(t *testing.T) {
	for _, name := range []string{"Service", ""} {
		a, b, at := inventoryNamedSample(t, name)
		report := NewExposureReport(at)
		if err := report.RetainCertificatePage(1, 1, 1<<20, true); err != nil {
			t.Fatal(err)
		}
		for _, row := range []InventoryRow{a, a, b} {
			if err := report.Add(row); err != nil {
				t.Fatal(err)
			}
		}
		if s := report.Result(true); s.Total != 2 || s.Rows != 0 || s.Exposed != 0 {
			t.Fatalf("unexpected counts %+v", s)
		}
		page, err := report.Page(1, 1)
		if err != nil || len(page) != 1 {
			t.Fatalf("page size %d, error %v", len(page), err)
		}
		v := page[0]
		want := []string{"DNS:Service.Example", "email:Owner@Example.TEST", "IP:2001:db8::1", "URI:https://Service.Example/Case"}
		if v.Thumbprint != thumb(b) || v.CN != name || v.Serial != "12" || !slices.Equal(v.SANs, want) ||
			v.IssuerDN != "CN=Issuer" || v.Algorithm != "ECDSA-P256" || v.GroupName != "alpha" ||
			v.PolicyVersion != 3 || v.IssueWindow != "normal" || v.Action != "none" || !v.IssuedAt.Equal(at) {
			t.Fatalf("unexpected identity %+v", v)
		}
		page[0].SANs[0] = "changed"
		again, err := report.Page(1, 1)
		if err != nil || len(again) != 1 || !slices.Equal(again[0].SANs, want) {
			t.Fatal("aliased page")
		}
	}
}

func TestPopulationInventoryBudget(t *testing.T) {
	a, _, at := inventorySample(t)
	report := NewExposureReport(at)
	if report.RetainCertificatePage(-1, 1, 100, true) == nil || report.RetainCertificatePage(0, 1, 0, true) == nil {
		t.Fatal("invalid bounds accepted")
	}
	if err := report.RetainCertificatePage(0, 1, 1, true); err != nil {
		t.Fatal(err)
	}
	if report.Add(a) != ErrInventoryPageSize || report.Result(true).Complete {
		t.Fatal("oversized row was not refused")
	}
	if _, err := report.Page(0, 1); err == nil {
		t.Fatal("incomplete page returned")
	}
}
