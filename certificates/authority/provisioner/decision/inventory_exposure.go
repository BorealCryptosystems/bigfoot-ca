// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package decision

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strconv"
	"time"

	"github.com/google/uuid"
)

// ErrInventoryPageSize signals that callers need a smaller page.
var ErrInventoryPageSize = errors.New("certificate inventory page too large")

// ExposureItem is an administrative, public-only row. Action describes the
// next policy step to investigate, never an assurance of a usable new key.
type ExposureItem struct {
	// CN may be empty. Never synthesize it from a SAN. Each SAN value carries
	// its X.509 name type and remains a separate array element.
	CN                 string       `json:"cn"`
	Subject            string       `json:"subject"`
	SANs               []string     `json:"sans"`
	Algorithm          string       `json:"algorithm"`
	SignerAlgorithm    string       `json:"signerAlgorithm"`
	SignatureAlgorithm string       `json:"signatureAlgorithm"`
	IssuerDN           string       `json:"issuerDN"`
	NotBefore          time.Time    `json:"notBefore"`
	IssuedAt           time.Time    `json:"issuedAt,omitzero"`
	GroupName          string       `json:"groupName"`
	PolicyVersion      uint64       `json:"policyVersion,omitempty"`
	IssueWindow        string       `json:"issueWindow,omitempty"`
	RenewWindow        string       `json:"renewWindow,omitempty"`
	RekeyWindow        string       `json:"rekeyWindow,omitempty"`
	Conforms           string       `json:"conforms"`
	Thumbprint         string       `json:"thumbprint"`
	Serial             string       `json:"serial"`
	Issuer             string       `json:"issuer"`
	Generation         string       `json:"generation"`
	Group              string       `json:"group"`
	Origin             string       `json:"origin,omitempty"`
	ReturnOrigin       string       `json:"returnOrigin,omitempty"`
	Expires            time.Time    `json:"expires"`
	Status             string       `json:"status"`
	Reasons            []string     `json:"reasons,omitempty"`
	Roles              []CryptoRole `json:"roles,omitempty"`
	Exceptions         []string     `json:"exceptions,omitempty"`
	Action             string       `json:"action"`
	Incomplete         bool         `json:"incomplete"`
}

// ExposureSummary counts each DER once per bucket, even when several
// dependencies match a restriction. Keys and issuers have distinct totals.
// CurrentUntil bounds already issued leaves only. FutureUntil is an upper
// bound for policy-permitted exposure, if known. It never predicts client
// deployment or external trust. Incomplete input suppresses projections.
type ExposureSummary struct {
	Rows            int            `json:"rows"`
	At              time.Time      `json:"at"`
	Complete        bool           `json:"complete"`
	Total           int            `json:"total"`
	Exposed         int            `json:"exposed"`
	ValidExposed    int            `json:"validExposed"`
	Uncertain       int            `json:"uncertain"`
	DistinctKeys    int            `json:"distinctKeys"`
	DistinctIssuers int            `json:"distinctIssuers"`
	DistinctCRLs    int            `json:"distinctCRLs"`
	ByStatus        map[string]int `json:"byStatus"`
	ByCause         map[string]int `json:"byCause"`
	ByRole          map[string]int `json:"byRole"`
	ByGroup         map[string]int `json:"byGroup"`
	ByGeneration    map[string]int `json:"byGeneration"`
	ByFamily        map[string]int `json:"byFamily"`
	ByProfile       map[string]int `json:"byProfile"`
	ByComponent     map[string]int `json:"byComponent"`
	ByHash          map[string]int `json:"byHash"`
	ByCurve         map[string]int `json:"byCurve"`
	ByBits          map[string]int `json:"byBits"`
	CurrentUntil    time.Time      `json:"currentUntil,omitzero"`
	FutureUntil     time.Time      `json:"futureUntil,omitzero"`
	Indeterminate   bool           `json:"indeterminate"`
}

// ExposureReport scans one fixed, already authorized snapshot. It retains
// public display fields for the requested rows, never leaf DER.
type ExposureReport struct {
	focus                     Algorithm
	authority                 string
	failed                    bool
	summary                   ExposureSummary
	seen, keys, issuers, crls map[string]bool
	rows                      []ExposureItem
	pageOnly                  bool
	inventory                 bool
	remaining                 int
	first, limit              int
	groups                    map[string]bool
}

// NewExposureReport fixes a reference time for the whole scan.
func NewExposureReport(at time.Time) *ExposureReport {
	return &ExposureReport{
		remaining: -1,
		failed:    !validTime(at),
		summary: ExposureSummary{
			At: at.UTC(), ByStatus: map[string]int{}, ByCause: map[string]int{}, ByRole: map[string]int{},
			ByGroup: map[string]int{}, ByGeneration: map[string]int{}, ByFamily: map[string]int{},
			ByProfile: map[string]int{}, ByComponent: map[string]int{}, ByHash: map[string]int{},
			ByCurve: map[string]int{}, ByBits: map[string]int{},
		},
		seen: map[string]bool{}, keys: map[string]bool{}, issuers: map[string]bool{}, crls: map[string]bool{}, groups: map[string]bool{},
	}
}

func (s *ExposureSummary) countUses(uses []CryptoUse) {
	var roles, families, profiles, components, hashes, curves, bits []string
	count := func(value string, seen *[]string, totals map[string]int) {
		if value != "" && !slices.Contains(*seen, value) {
			*seen = append(*seen, value)
			totals[value]++
		}
	}
	for _, u := range uses {
		count(string(u.Role), &roles, s.ByRole)
		count(AlgorithmFamily(u.Algorithm), &families, s.ByFamily)
		count(algorithmLabel(u.Algorithm), &profiles, s.ByProfile)
		count(u.Hash, &hashes, s.ByHash)
		count(u.Algorithm.Curve, &curves, s.ByCurve)
		if u.Algorithm.Bits != 0 {
			count(strconv.FormatUint(uint64(u.Algorithm.Bits), 10), &bits, s.ByBits)
		}
		for _, part := range AlgorithmComponents(u.Algorithm) {
			count(algorithmLabel(part), &components, s.ByComponent)
		}
	}
}

func (e inventoryEntry) action(at time.Time) string {
	if e.status != "valid" {
		return "inspect-status"
	}
	p := e.row.Rules.Policy
	if p == nil {
		return "inspect-issuer-policy"
	}
	w := activeWindow(p, Rekey, at)
	if w == nil || !w.Allow {
		return "rekey-blocked"
	}
	gen, err := uuid.Parse(e.row.Generation)
	if err != nil {
		return "inspect-issuer-policy"
	}
	target, reason := generationFor(w, gen)
	if reason != "" {
		return "inspect-issuer-policy"
	}
	if uuid.UUID(target).String() != e.row.Generation {
		return "check-target-generation"
	}
	for _, a := range w.Profiles {
		uses := slices.DeleteFunc(slices.Clone(e.row.Uses), func(u CryptoUse) bool { return u.Role == CRLSignature })
		uses = append(uses, CryptoUse{Role: HolderProof, Algorithm: e.row.Subject, Generation: e.row.Generation})
		f := PopulationFacts{
			Group: e.row.Group, Operation: Rekey, Now: at, Generation: target, PreviousGeneration: target,
			PredecessorSHA256: e.fingerprint, Subject: a, Signer: e.row.Signer, Uses: uses,
			NotBefore: at.UTC().Truncate(time.Second), NotAfter: at.UTC().Truncate(time.Second).Add(time.Second),
		}
		d := EvaluatePopulation(f, e.row.Rules)
		if d.Allowed() && len(d.Exceptions) == 0 && len(d.Restrictions) == 0 {
			return "check-compliant-rekey"
		}
	}
	return "inspect-restrictions"
}

// RetainPage bounds the displayed rows kept during a full inventory scan.
// A zero limit collects totals only. Call it before adding any certificate.
// The report still retains distinct public identifiers for deduplication.
func (r *ExposureReport) RetainPage(offset, limit int) error {
	if r == nil || r.failed || r.seen == nil || r.summary.Total != 0 || offset < 0 || limit < 0 || limit > 1000 {
		return ErrSelection
	}
	r.pageOnly, r.first, r.limit = true, offset, limit
	r.inventory, r.remaining = false, -1
	return nil
}

// RetainCertificatePage selects the population of the page before scanning.
// inventory includes unaffected certificates. The byte budget bounds total
// serialized row data retained on behalf of a remote administrative reader.
func (r *ExposureReport) RetainCertificatePage(offset, limit, maxBytes int, inventory bool) error {
	if maxBytes <= 0 || r == nil || inventory && r.focus != (Algorithm{}) {
		return ErrSelection
	}
	if err := r.RetainPage(offset, limit); err != nil {
		return err
	}
	r.inventory = inventory
	r.remaining = maxBytes
	return nil
}

// Fill identity fields only for rows on the requested page. The subject
// profile comes from the parsed SPKI, including when the issuer differs.
func (e inventoryEntry) describe(item *ExposureItem, at time.Time) {
	c := e.cert
	item.CN = c.Subject.CommonName
	item.Subject = c.Subject.String()
	item.IssuerDN = c.Issuer.String()
	item.SANs = make([]string, 0, len(c.DNSNames)+len(c.EmailAddresses)+len(c.IPAddresses)+len(c.URIs))
	for _, name := range c.DNSNames {
		item.SANs = append(item.SANs, "DNS:"+name)
	}
	for _, mail := range c.EmailAddresses {
		item.SANs = append(item.SANs, "email:"+mail)
	}
	for _, ip := range c.IPAddresses {
		item.SANs = append(item.SANs, "IP:"+ip.String())
	}
	for _, uri := range c.URIs {
		item.SANs = append(item.SANs, "URI:"+uri.String())
	}
	item.NotBefore = c.NotBefore.UTC()
	item.IssuedAt = e.row.IssuedAt.UTC()
	item.Algorithm = algorithmLabel(e.row.Subject)
	item.SignerAlgorithm = algorithmLabel(e.row.Signer)
	if c.SignatureAlgorithm != x509.UnknownSignatureAlgorithm {
		item.SignatureAlgorithm = c.SignatureAlgorithm.String()
	}
	item.GroupName = e.row.GroupName
	if p := e.row.Rules.Policy; p != nil {
		item.PolicyVersion = p.Version
		for _, w := range p.Windows {
			if !inInterval(at, w.Start, w.End) {
				continue
			}
			switch w.Operation {
			case Issue:
				item.IssueWindow = w.ID
			case Renew:
				item.RenewWindow = w.ID
			case Rekey:
				item.RekeyWindow = w.ID
			}
		}
	}
	switch e.conforms(at) {
	case isTrue:
		item.Conforms = "true"
	case isFalse:
		item.Conforms = "false"
	default:
		item.Conforms = "unknown"
	}
}

// Add processes a single certificate. A rejected row invalidates any claim
// of completeness, including after a caller accidentally ignores the error.
func (r *ExposureReport) Add(row InventoryRow) error {
	if r == nil || r.failed || r.seen == nil {
		return ErrSelection
	}
	s := &r.summary
	e, err := readEntry(row, s.At)
	if err != nil || r.authority != "" && r.authority != row.Authority || ValidatePopulationRules(row.Rules) != nil {
		r.failed = true
		return ErrSelection
	}
	if r.seen[e.fingerprint] {
		return nil
	}
	r.authority = row.Authority
	r.seen[e.fingerprint] = true
	r.keys[e.key] = true
	if row.Generation != "" {
		r.issuers[row.Generation] = true
	}
	if row.CRLIdentifier != "" {
		r.crls[row.CRLIdentifier] = true
	}
	s.Total++
	s.ByGroup[row.Group]++
	if row.Generation != "" {
		s.ByGeneration[row.Generation]++
	}
	uses := e.publicUses()
	s.countUses(uses)
	r.observeGroup(row.Group, row.Rules)
	causes, grants, partial := e.exposures(s.At)
	var focusRoles []CryptoRole
	if r.focus != (Algorithm{}) {
		for _, u := range uses {
			if (u.Algorithm == r.focus || slices.Contains(AlgorithmComponents(u.Algorithm), r.focus)) && !slices.Contains(focusRoles, u.Role) {
				focusRoles = append(focusRoles, u.Role)
			}
		}
		if len(focusRoles) == 0 {
			causes = nil
		} else {
			causes = append(causes, "profile:"+algorithmLabel(r.focus))
		}
	}
	if partial {
		s.Uncertain++
	}
	index := s.Rows
	if len(causes) > 0 || partial {
		s.Rows++
	} else if !r.inventory {
		return nil
	}
	if r.inventory {
		index = s.Total - 1
	}
	if len(causes) > 0 {
		s.Exposed++
		s.ByStatus[e.status]++
		if e.status == "valid" {
			s.ValidExposed++
		}
		if (e.status == "valid" || e.status == "future") && e.cert.NotAfter.After(s.CurrentUntil) {
			s.CurrentUntil = e.cert.NotAfter.UTC()
		}
		for _, v := range causes {
			s.ByCause[v]++
		}
	}
	if r.pageOnly && (index < r.first || index-r.first >= r.limit) {
		return nil
	}
	item := ExposureItem{
		Roles:      focusRoles,
		Thumbprint: e.fingerprint, Serial: e.cert.SerialNumber.String(), Issuer: row.Issuer, Generation: row.Generation,
		Group: row.Group, Origin: row.Origin, ReturnOrigin: row.ReturnOrigin, Expires: e.cert.NotAfter.UTC(), Status: e.status,
		Reasons: causes, Exceptions: grants, Incomplete: partial,
	}
	if partial {
		item.Action = "inspect-dependencies"
	} else if len(causes) > 0 || e.status != "valid" {
		item.Action = e.action(s.At)
	} else {
		item.Action = "none"
	}
	if len(causes) > 0 {
		for _, rule := range row.Rules.Restrictions {
			if !slices.Contains(causes, rule.ID) {
				continue
			}
			for _, u := range uses {
				if rule.MatchesUse(u) && !slices.Contains(item.Roles, u.Role) {
					item.Roles = append(item.Roles, u.Role)
				}
			}
		}
	}
	e.describe(&item, s.At)
	if r.remaining >= 0 {
		encoded, err := json.Marshal(item)
		if err != nil {
			r.failed = true
			return ErrSelection
		}
		if len(encoded)+1 > r.remaining {
			r.failed = true
			return ErrInventoryPageSize
		}
		r.remaining -= len(encoded) + 1
	}
	r.rows = append(r.rows, item)
	return nil
}

// Page returns a detached page of the selected certificate set in
// snapshot order. Pagination does not change counts or projections.
func (r *ExposureReport) Page(offset, limit int) ([]ExposureItem, error) {
	if r == nil || r.failed || offset < 0 || limit < 1 || limit > 1000 || (!r.inventory && offset > r.summary.Rows) || offset > r.summary.Total {
		return nil, ErrSelection
	}
	if r.pageOnly {
		if offset != r.first || limit != r.limit {
			return nil, ErrSelection
		}
		offset = 0
	}
	page := slices.Clone(r.rows[offset : offset+min(len(r.rows)-offset, limit)])
	for i := range page {
		page[i].SANs = slices.Clone(page[i].SANs)
		page[i].Reasons = slices.Clone(page[i].Reasons)
		page[i].Roles = slices.Clone(page[i].Roles)
		page[i].Exceptions = slices.Clone(page[i].Exceptions)
	}
	return page, nil
}

// Result returns detached totals. Only the caller can attest that it read
// the entire authorized snapshot and supplied all groups, including empty ones.
func (r *ExposureReport) Result(complete bool) ExposureSummary {
	if r == nil {
		return ExposureSummary{Indeterminate: true}
	}
	s := r.summary
	s.ByStatus = maps.Clone(s.ByStatus)
	s.ByCause = maps.Clone(s.ByCause)
	s.ByRole = maps.Clone(s.ByRole)
	s.ByGroup = maps.Clone(s.ByGroup)
	s.ByGeneration = maps.Clone(s.ByGeneration)
	s.ByFamily = maps.Clone(s.ByFamily)
	s.ByProfile = maps.Clone(s.ByProfile)
	s.ByComponent = maps.Clone(s.ByComponent)
	s.ByHash = maps.Clone(s.ByHash)
	s.ByCurve = maps.Clone(s.ByCurve)
	s.ByBits = maps.Clone(s.ByBits)
	s.DistinctKeys = len(r.keys)
	s.DistinctIssuers = len(r.issuers)
	s.DistinctCRLs = len(r.crls)
	s.Complete = complete && !r.failed && s.Uncertain == 0 && validTime(s.At)
	if !s.Complete {
		s.Indeterminate = true
		s.CurrentUntil = time.Time{}
	}
	if s.Indeterminate {
		s.FutureUntil = time.Time{}
	}
	return s
}

// NewProfileExposureReport selects an exact profile in any public role or
// component without changing the active rules. Totals still cover all rows.
// Exposure in this view means a match, never an assertion of compromise.
func NewProfileExposureReport(at time.Time, a Algorithm) (*ExposureReport, error) {
	if !validKeyAlgorithm(a) {
		return nil, ErrSelection
	}
	r := NewExposureReport(at)
	r.focus = a
	return r, nil
}
