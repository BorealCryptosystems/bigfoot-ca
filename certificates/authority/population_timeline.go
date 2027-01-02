// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"slices"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
)

// PopulationPeriod locates a window (or a gap) in the returned group's
// configuration. Effect is a profile-independent routing constraint at the
// reference instant or the start of a future period. Only a simulation can
// evaluate a specific subject and predecessor. Closed windows convey no
// information about which revision was active when a holder signed.
type PopulationPeriod struct {
	Operation  decision.Operation `json:"operation"`
	Window     string             `json:"window,omitempty"`
	Start      time.Time          `json:"start,omitzero"`
	End        time.Time          `json:"end,omitzero"`
	Current    bool               `json:"current"`
	Effect     string             `json:"effect"`
	NextChange time.Time          `json:"nextChange,omitzero"`
}

func describePopulationPeriods(g registry.CertificateGroup, rules decision.PopulationRules, at time.Time, available []string) []PopulationPeriod {
	var periods []PopulationPeriod
	for _, op := range []decision.Operation{decision.Issue, decision.Renew, decision.Rekey} {
		var windows []decision.Window
		if g.Policy != nil {
			for _, w := range g.Policy.Windows {
				if w.Operation == op {
					windows = append(windows, w)
				}
			}
		}
		slices.SortFunc(windows, func(a, b decision.Window) int { return a.Start.Compare(b.Start) })
		var start time.Time
		add := func(w decision.Window) {
			period := PopulationPeriod{Operation: op, Window: w.ID, Start: w.Start, End: w.End}
			period.Current = !at.Before(w.Start) && (w.End.IsZero() || at.Before(w.End))
			switch {
			case g.State == registry.GroupArchived || g.State == registry.GroupDisabled && op == decision.Issue:
				period.Effect = "GROUP_DENIED"
			case g.Policy == nil:
				period.Effect = "BASE_POLICY"
			case w.ID == "":
				period.Effect = "NO_ACTIVE_WINDOW"
			case !w.Allow:
				period.Effect = "OPERATION_DENIED"
			case !w.End.IsZero() && !at.Before(w.End):
				period.Effect = "PAST_WINDOW"
			case !w.Deadline.IsZero() && !at.Before(w.Deadline):
				period.Effect = "VALIDITY_EXHAUSTED"
			case w.Generation == decision.PredecessorGeneration:
				period.Effect = "PREDECESSOR_REQUIRED"
			case !slices.Contains(available, w.Generation):
				period.Effect = "ISSUER_UNAVAILABLE"
			default:
				period.Effect = "SUBJECT_REQUIRED"
			}
			if period.Current {
				observe := func(times ...time.Time) {
					for _, t := range times {
						if t.After(at) && (period.NextChange.IsZero() || t.Before(period.NextChange)) {
							period.NextChange = t.UTC()
						}
					}
				}
				observe(w.End, w.Deadline)
				for _, r := range rules.Restrictions {
					if (r.Group == "" || r.Group == g.ID.String()) && slices.Contains(r.Operations, op) {
						observe(r.Start, r.End, r.BlockAt)
					}
				}
				for _, e := range rules.Exceptions {
					if e.Operation == op {
						observe(e.Start, e.End, e.Deadline)
					}
				}
			}
			periods = append(periods, period)
		}
		for _, w := range windows {
			if start.Before(w.Start) {
				add(decision.Window{Start: start, End: w.Start})
			}
			add(w)
			start = w.End
		}
		if !start.IsZero() || len(windows) == 0 {
			add(decision.Window{Start: start})
		}
	}
	return periods
}
