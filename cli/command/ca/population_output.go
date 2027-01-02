// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
)

func populationInstant(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.UTC().Format(time.RFC3339)
}

func writePopulation(w io.Writer, view *authority.PopulationView, format string, request authority.PopulationRequest) error {
	if view == nil || w == nil {
		return errPopulationInput
	}
	switch format {
	case "json":
		return json.NewEncoder(w).Encode(view)
	case "table", "csv", "html":
		return renderPopulationReport(w, view, format, request)
	case "":
		// Preserve full review details for proposals and individual records.
	default:
		return errPopulationInput
	}
	var text strings.Builder
	fmt.Fprintf(&text, "Authority %s   Revision %d   %s\n", view.Authority, view.Revision.Number, view.At.UTC().Format(time.RFC3339))
	if view.Fingerprint != "" {
		fmt.Fprintf(&text, "Plan %s\n", view.Fingerprint)
	}
	switch {
	case view.Activation != nil:
		fmt.Fprintf(&text, "Activated revision %d\n", view.Activation.Revision.Number)
	case view.Approval != nil:
		text.WriteString("Approved. Activation is a separate operation.\n")
	case populationProposal(view.Action):
		text.WriteString("Prepared for review. No approval or activation requested.\n")
	}
	for _, group := range view.Groups {
		fmt.Fprintf(&text, "Group %q   %s   %s", group.Name, group.ID, group.State)
		if count, ok := view.Counts[group.ID.String()]; ok {
			fmt.Fprintf(&text, "   %d members", count)
		}
		if group.Policy == nil {
			text.WriteString("   No active group policy\n")
			continue
		}
		fmt.Fprintf(&text, "   Policy %d\n", group.Policy.Version)
		for _, op := range []decision.Operation{decision.Issue, decision.Renew, decision.Rekey} {
			found := false
			for _, rule := range group.Policy.Windows {
				if rule.Operation != op || view.At.Before(rule.Start) || !rule.End.IsZero() && !view.At.Before(rule.End) {
					continue
				}
				found = true
				fmt.Fprintf(&text, "  %s   window %q   allow=%t   issuer=%q   maxSeconds=%d\n", op, rule.ID, rule.Allow, rule.Generation, rule.MaxSeconds)
			}
			if !found {
				fmt.Fprintf(&text, "  %s   No active window\n", op)
			}
		}
	}
	for _, interval := range view.Timeline {
		if view.Action != "policy.timeline" && !interval.Current {
			continue
		}
		label := interval.Window
		if label == "" {
			label = "(none)"
		}
		fmt.Fprintf(&text, "  %s   [%s, %s)   window %q   effect %q   next %s\n", interval.Operation, populationInstant(interval.Start), populationInstant(interval.End), label, interval.Effect, populationInstant(interval.NextChange))
	}
	for _, f := range view.Findings {
		fmt.Fprintf(&text, "  Finding %q   %s   window %q   constraint %q   at %s\n", f.Code, f.Operation, f.Window, f.Constraint, populationInstant(f.At))
	}
	if d := view.Decision; d != nil {
		fmt.Fprintf(&text, "Decision for %q   allowed=%t   reason=%q\n", d.Operation, d.Allowed(), d.Reason)
	}
	if s := view.Summary; s != nil {
		fmt.Fprintf(&text, "Certificates %d   Exposed %d   Valid exposed %d   Uncertain %d\n", s.Total, s.Exposed, s.ValidExposed, s.Uncertain)
		if !s.Complete {
			text.WriteString("Incomplete inventory. Totals cover observed certificates only.\n")
		}
		if s.Indeterminate {
			text.WriteString("Future exposure has no established end date.\n")
		}
	}
	if view.Cursor != "" {
		fmt.Fprintf(&text, "Next page   --cursor %q\n", view.Cursor)
	}
	// Preserve every returned parameter, warning and assumption in the human
	// view. JSON encoding escapes terminal control characters in labels.
	text.WriteString("\nAdministrative details\n")
	if _, err := io.WriteString(w, text.String()); err != nil {
		return err
	}
	out := json.NewEncoder(w)
	out.SetIndent("", "  ")
	return out.Encode(view)
}
