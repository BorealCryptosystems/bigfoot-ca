// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
)

// The first columns form a compact table. Additional fields are shown
// beneath each HTML record and remain individual columns in a CSV export.
type populationReport struct {
	View          *authority.PopulationView
	Title         string
	Scope         string
	Columns       []string
	Primary       int
	Rows          [][]string
	Metrics       []reportMetric
	Distributions []reportDistribution
	Schedule      []reportMetric
	Warnings      []string
}

type reportMetric struct {
	Label string
	Value int
}

type reportDistribution struct {
	Label  string
	Counts []reportMetric
	Peak   int
}

func reportDate(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func reportProfile(a decision.Algorithm) string {
	if a.Bits != 0 {
		return fmt.Sprintf("%s-%d", a.Name, a.Bits)
	}
	if a.Curve != "" {
		return a.Name + "-" + a.Curve
	}
	return a.Name
}

func reportList[T ~string](values []T) string {
	parts := make([]string, len(values))
	for i, v := range values {
		parts[i] = string(v)
	}
	return strings.Join(parts, ", ")
}

func (r *populationReport) columns(title string, primary int, names string) {
	r.Title = title
	r.Primary = primary
	r.Columns = strings.Fields(names)
}

func (r *populationReport) add(values ...string) {
	r.Rows = append(r.Rows, values)
}

func (r *populationReport) distribution(name string, counts map[string]int) {
	if len(counts) == 0 {
		return
	}
	d := reportDistribution{Label: name}
	for _, label := range slices.Sorted(maps.Keys(counts)) {
		d.Counts = append(d.Counts, reportMetric{label, counts[label]})
		d.Peak = max(d.Peak, counts[label])
	}
	r.Distributions = append(r.Distributions, d)
}

func (r *populationReport) summary(s *decision.ExposureSummary) {
	if !s.Complete {
		r.Warnings = append(r.Warnings, "Incomplete inventory. Totals cover observed certificates only.")
	}
	if s.Indeterminate {
		r.Warnings = append(r.Warnings, "Future exposure has no established end date.")
	}
	r.Metrics = []reportMetric{
		{"total", s.Total}, {"exposed", s.Exposed}, {"validExposed", s.ValidExposed}, {"uncertain", s.Uncertain},
		{"distinctKeys", s.DistinctKeys}, {"distinctIssuers", s.DistinctIssuers}, {"distinctCRLs", s.DistinctCRLs}, {"rows", s.Rows},
	}
	r.distribution("byFamily", s.ByFamily)
	r.distribution("byProfile", s.ByProfile)
	r.distribution("byGroup", s.ByGroup)
	r.distribution("byGeneration", s.ByGeneration)
	r.distribution("byStatus", s.ByStatus)
	r.distribution("byCause", s.ByCause)
	r.distribution("byRole", s.ByRole)
	r.distribution("byComponent", s.ByComponent)
	r.distribution("byHash", s.ByHash)
	r.distribution("byCurve", s.ByCurve)
	r.distribution("byBits", s.ByBits)
}

// Describe filters without copying personal data from an expression or CSV.
func reportScope(in authority.PopulationRequest) string {
	var scope []string
	if in.Group != "" {
		scope = append(scope, "Group "+in.Group)
	}
	if in.Algorithm != "" {
		scope = append(scope, "Algorithm "+in.Algorithm)
	}
	if in.Name != "" {
		scope = append(scope, "Rule "+in.Name)
	}
	if in.Select != (decision.SelectionFilter{}) {
		scope = append(scope, "Filtered selection")
	}
	if in.Cursor != "" {
		scope = append(scope, "Continuation page")
	}
	return strings.Join(scope, " / ")
}

func renderPopulationReport(w io.Writer, v *authority.PopulationView, format string, in authority.PopulationRequest) error {
	if in.Action != "" && v.Action != in.Action {
		return errPopulationInput
	}
	r := populationReport{View: v, Scope: reportScope(in)}
	if v.Summary != nil {
		r.summary(v.Summary)
	}
	if x := v.Selection; x != nil {
		if len(x.InvalidLines) > 0 || len(x.Unknown) > 0 {
			r.Warnings = append(r.Warnings, "Selection incomplete. Inspect --json for invalid lines and unknown fingerprints.")
		}
		if len(x.Duplicates) > 0 {
			r.Warnings = append(r.Warnings, fmt.Sprintf("%d duplicate selections. See --json for fingerprints.", len(x.Duplicates)))
		}
	}
	r.Warnings = append(r.Warnings, v.Assumptions...)
	switch v.Action {
	case "group.list":
		r.columns("Certificate groups", 5, "name state members policyVersion group description")
		for _, g := range v.Groups {
			count, policy := "", ""
			if n, ok := v.Counts[g.ID.String()]; ok {
				count = strconv.Itoa(n)
			}
			if g.Policy != nil {
				policy = fmt.Sprint(g.Policy.Version)
			}
			r.add(g.Name, string(g.State), count, policy, g.ID.String(), g.Description)
		}
	case "group.search":
		r.columns("Certificate membership", 2, "thumbprint current assigned origin issuance historical")
		for _, m := range v.Members {
			r.add(fmt.Sprintf("%x", m.Fingerprint), m.Current.String(), m.Assigned.String(), m.Origin.String(), m.Issuance.String(), strconv.FormatBool(m.Historical))
		}
	case "group.history":
		r.columns("Membership changes", 3, "from to thumbprint origin")
		for _, m := range v.Moves {
			r.add(m.From.String(), m.To.String(), fmt.Sprintf("%x", m.Fingerprint), m.Origin.String())
		}
	case "plan.list":
		r.columns("Population plans", 5, "at action author count fingerprint command reason emergency")
		for _, p := range v.Plans {
			r.add(reportDate(p.At), p.Action, p.Author, fmt.Sprint(p.Count), fmt.Sprintf("%x", p.Fingerprint()), p.Command, p.Reason, strconv.FormatBool(p.Emergency))
		}
	case "policy.timeline":
		r.columns("Policy timeline", 6, "operation start end effect current window nextChange")
		for _, p := range v.Timeline {
			r.add(string(p.Operation), reportDate(p.Start), reportDate(p.End), p.Effect, strconv.FormatBool(p.Current), p.Window, reportDate(p.NextChange))
		}
	case "policy.audit":
		r.columns("Policy findings", 4, "code operation effectiveAt group window constraint version")
		for _, f := range v.Findings {
			r.add(f.Code, string(f.Operation), reportDate(f.At), f.Group, f.Window, f.Constraint, fmt.Sprint(f.Version))
		}
	case "restriction.list":
		r.columns("Cryptographic restrictions", 4, "id state operations roles group generation family profile component curve bits hash start blockAt end allowException version author reason reference")
		for _, x := range v.Restrictions {
			r.add(x.ID, string(x.State), reportList(x.Operations), reportList(x.Roles), x.Group, x.Generation, x.Family,
				reportProfile(x.Profile), reportProfile(x.Component), x.Curve, fmt.Sprint(x.Bits), x.Hash, reportDate(x.Start), reportDate(x.BlockAt),
				reportDate(x.End), strconv.FormatBool(x.AllowException), fmt.Sprint(x.Version), x.Author, x.Reason, x.Reference)
		}
	case "exception.list":
		r.columns("Policy exceptions", 4, "id operation start end restrictionId windowId targetVersion group generation profile predecessorSHA256 deadline maxSeconds version author approver reason reference")
		for _, e := range v.Exceptions {
			r.add(e.ID, string(e.Operation), reportDate(e.Start), reportDate(e.End), e.RestrictionID, e.WindowID, fmt.Sprint(e.TargetVersion), e.Group,
				e.Generation, reportProfile(e.Profile), e.PredecessorSHA256, reportDate(e.Deadline), fmt.Sprint(e.MaxSeconds), fmt.Sprint(e.Version), e.Author, e.Approver, e.Reason, e.Reference)
		}
	case "crypto.summary":
		r.Title = "Cryptographic inventory"
	case "crypto.impact", "crypto.inventory":
		title, items := "Certificate exposure", v.Exposure
		if v.Action == "crypto.inventory" {
			title, items = "Certificate inventory", v.Inventory
		}
		r.columns(title, 8, "serial status expires action thumbprint issuer generation group origin returnOrigin reasons roles exceptions incomplete "+
			"cn subject sans algorithm signerAlgorithm signatureAlgorithm issuerDN notBefore issuedAt groupName policyVersion issueWindow renewWindow rekeyWindow conforms")
		months := map[string]int{}
		for _, e := range items {
			sans := strings.Join(e.SANs, " | ")
			if format == "csv" {
				encoded, err := json.Marshal(e.SANs)
				if err != nil {
					return err
				}
				sans = string(encoded)
			}
			version := ""
			if e.PolicyVersion != 0 {
				version = strconv.FormatUint(e.PolicyVersion, 10)
			}
			r.add(e.Serial, e.Status, reportDate(e.Expires), e.Action, e.Thumbprint, e.Issuer, e.Generation, e.Group, e.Origin, e.ReturnOrigin,
				reportList(e.Reasons), reportList(e.Roles), reportList(e.Exceptions), strconv.FormatBool(e.Incomplete),
				e.CN, e.Subject, sans, e.Algorithm, e.SignerAlgorithm, e.SignatureAlgorithm, e.IssuerDN, reportDate(e.NotBefore), reportDate(e.IssuedAt), e.GroupName, version, e.IssueWindow, e.RenewWindow, e.RekeyWindow, e.Conforms)
			if (e.Status == "valid" || e.Status == "future") && !e.Expires.IsZero() {
				months[e.Expires.UTC().Format("2006-01")]++
			}
		}
		// Keep the existing impact CSV fields in order. Prioritize identity
		// and the full fingerprint in both human-readable views.
		if format != "csv" {
			primary := []string{"cn", "algorithm", "issuerDN", "serial", "expires", "status", "action", "thumbprint"}
			r.Primary = len(primary)
			for i, name := range primary {
				j := slices.Index(r.Columns, name)
				r.Columns[i], r.Columns[j] = r.Columns[j], r.Columns[i]
				for _, row := range r.Rows {
					row[i], row[j] = row[j], row[i]
				}
			}
		}
		for _, month := range slices.Sorted(maps.Keys(months)) {
			r.Schedule = append(r.Schedule, reportMetric{month, months[month]})
		}
	default:
		return errPopulationInput
	}
	switch format {
	case "csv":
		return r.csv(w)
	case "html":
		return r.html(w)
	default:
		return r.table(w)
	}
}
