// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bufio"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Keep controls, including terminal escape and bidirectional overrides,
// visible without letting them change the layout of the report.
func reportText(s string) string {
	if strings.IndexFunc(s, func(c rune) bool { return !unicode.IsPrint(c) }) < 0 {
		return s
	}
	q := strconv.Quote(s)
	return q[1 : len(q)-1]
}

func reportCSVCell(s string) string {
	first, _ := utf8.DecodeRuneInString(strings.TrimLeftFunc(s, func(c rune) bool {
		return unicode.IsSpace(c) || !unicode.IsPrint(c)
	}))
	if strings.ContainsRune("=+-@＝＋－＠", first) {
		return "'" + reportText(s)
	}
	return reportText(s)
}

// One rectangular schema per action. Keep the cursor and warnings on
// the first row only so a long cursor does not multiply by the page size.
func (r *populationReport) csv(w io.Writer) error {
	v := r.View
	if s := v.Selection; s != nil && (len(s.InvalidLines) > 0 || len(s.Unknown) > 0) {
		return errors.New("incomplete selection: inspect --json before exporting CSV")
	}
	if strings.HasPrefix(v.Action, "crypto.") && v.Summary == nil {
		return errors.New("missing inventory summary: inspect --json")
	}
	writer := csv.NewWriter(w)
	writer.UseCRLF = true
	columns := r.Columns
	if v.Action == "crypto.summary" {
		columns = []string{"dimension", "label", "value"}
	}
	header := []string{"authority", "revision", "at"}
	header = append(header, columns...)
	prefix := []string{v.Authority.String(), fmt.Sprint(v.Revision.Number), reportDate(v.At)}
	var bounds []string
	if s := v.Summary; s != nil {
		header = append(header, "complete", "indeterminate", "currentUntil", "futureUntil")
		bounds = []string{strconv.FormatBool(s.Complete), strconv.FormatBool(s.Indeterminate), reportDate(s.CurrentUntil), reportDate(s.FutureUntil)}
	}
	header = append(header, "scope", "warnings", "nextCursor")
	if err := writer.Write(header); err != nil {
		return err
	}
	scope, warnings, cursor := r.Scope, strings.Join(r.Warnings, " | "), v.Cursor
	emit := func(row []string) error {
		fields := make([]string, 0, len(header))
		fields = append(fields, prefix...)
		fields = append(fields, row...)
		fields = append(fields, bounds...)
		fields = append(fields, scope, warnings, cursor)
		scope, warnings, cursor = "", "", ""
		for i, s := range fields {
			fields[i] = reportCSVCell(s)
		}
		return writer.Write(fields)
	}
	if v.Action == "crypto.summary" {
		for _, m := range r.Metrics {
			if err := emit([]string{"summary", m.Label, strconv.Itoa(m.Value)}); err != nil {
				return err
			}
		}
		for _, d := range r.Distributions {
			for _, m := range d.Counts {
				if err := emit([]string{d.Label, m.Label, strconv.Itoa(m.Value)}); err != nil {
					return err
				}
			}
		}
	} else {
		for _, row := range r.Rows {
			if err := emit(row); err != nil {
				return err
			}
		}
	}
	writer.Flush()
	return writer.Error()
}

func (r *populationReport) table(w io.Writer) error {
	out := bufio.NewWriter(w)
	v := r.View
	fmt.Fprintf(out, "%s   |   %s   |   Revision %d   |   %s\n", r.Title, v.Authority, v.Revision.Number, reportDate(v.At))
	if r.Scope != "" {
		fmt.Fprintln(out, reportText(r.Scope))
	}
	for _, note := range r.Warnings {
		fmt.Fprintln(out, reportText(note))
	}
	if s := v.Summary; s != nil {
		fmt.Fprintf(out, "\nCertificates %d   Exposed %d   Valid exposed %d   Uncertain %d\n", s.Total, s.Exposed, s.ValidExposed, s.Uncertain)
		fmt.Fprintf(out, "Distinct keys %d   Issuers %d   CRLs %d   Impact rows %d\n", s.DistinctKeys, s.DistinctIssuers, s.DistinctCRLs, s.Rows)
		fmt.Fprintf(out, "Current exposure until  %s\nFuture exposure until   %s\n", populationInstant(s.CurrentUntil), populationInstant(s.FutureUntil))
		if v.Action == "crypto.summary" {
			fmt.Fprintln(out, "\nDistribution   Count     Label")
			for _, d := range r.Distributions {
				for _, m := range d.Counts {
					fmt.Fprintf(out, "%-13s  %-8d  %s\n", d.Label, m.Value, reportText(m.Label))
				}
			}
		}
	}
	if len(r.Columns) > 0 {
		fmt.Fprintf(out, "\n%d rows on this page\n", len(r.Rows))
		r.printRows(out)
	}
	if v.Cursor != "" {
		fmt.Fprintf(out, "\nNext page   --cursor %q\n", v.Cursor)
	}
	return out.Flush()
}

func (r *populationReport) printRows(w io.Writer) {
	// Bound padding even for a very long user-provided label. Long values
	// remain intact, with subsequent columns shifted on that row only.
	const maxPadding = 64
	widths := make([]int, r.Primary)
	for i, s := range r.Columns[:r.Primary] {
		widths[i] = len(s)
	}
	for _, row := range r.Rows {
		for i, s := range row[:r.Primary] {
			widths[i] = min(maxPadding, max(widths[i], utf8.RuneCountInString(reportText(s))))
		}
	}
	line := func(row []string) {
		for i, s := range row[:r.Primary] {
			if s == "" {
				s = "-"
			}
			if i == r.Primary-1 {
				fmt.Fprintln(w, reportText(s))
			} else {
				fmt.Fprintf(w, "%-*s  ", widths[i], reportText(s))
			}
		}
	}
	line(r.Columns)
	for _, row := range r.Rows {
		line(row)
	}
	if len(r.Rows) > 0 && len(r.Columns) > r.Primary {
		fmt.Fprintln(w, "\nUse --format csv or html for additional columns, or --json for the full response.")
	}
}
