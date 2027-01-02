// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestPopulationReportFormats(t *testing.T) {
	now := time.Date(2027, 1, 1, 1, 0, 0, 0, time.FixedZone("east", 3600))
	id := uuid.New()
	for action, field := range map[string]string{
		"group.list": "name", "group.search": "thumbprint", "group.history": "from", "plan.list": "fingerprint",
		"restriction.list": "operations", "exception.list": "restrictionId", "policy.audit": "code",
		"policy.timeline": "window", "crypto.summary": "dimension", "crypto.impact": "serial", "crypto.inventory": "cn",
	} {
		t.Run(action, func(t *testing.T) {
			v := &authority.PopulationView{
				Authority: id, At: now, Action: action, Cursor: "more",
				Groups:       []registry.CertificateGroup{{ID: id, Name: "named", State: registry.GroupActive}},
				Counts:       map[string]int{id.String(): 2},
				Plans:        []registry.PopulationPlan{{Action: "configure", Author: "operator"}},
				Members:      []registry.CertificateMembership{{Assigned: id, Current: id}},
				Moves:        []registry.GroupMove{{From: id, To: uuid.New()}},
				Timeline:     []authority.PopulationPeriod{{Window: "winter", Start: now}},
				Findings:     []decision.PolicyFinding{{Code: "NO_ALLOWED_PROFILE"}},
				Restrictions: []decision.Restriction{{ID: "old", Operations: []decision.Operation{decision.Renew}}},
				Exceptions:   []decision.Exemption{{ID: "grace", RestrictionID: "old"}},
			}
			if strings.HasPrefix(action, "crypto.") {
				v.Summary = &decision.ExposureSummary{At: now, Total: 6, Exposed: 5, ValidExposed: 3, Uncertain: 1, Rows: 5,
					ByProfile: map[string]int{"RSA": 2, "ECDSA": 4}, Indeterminate: true}
				v.Exposure = []decision.ExposureItem{
					{Serial: "123", Status: "valid", Expires: now, Reasons: []string{"retirement"}},
					{Serial: "456", Status: "revoked", Expires: now.AddDate(0, 1, 0)},
				}
			}
			if action == "crypto.inventory" {
				v.Inventory, v.Exposure = v.Exposure, nil
			}
			req := authority.PopulationRequest{Action: action, Group: "named", Cursor: "previous"}
			var buf bytes.Buffer
			for _, format := range []string{"table", "html", "csv", "json"} {
				buf.Reset()
				require.NoError(t, writePopulation(&buf, v, format, req))
				out := buf.String()
				require.Contains(t, out, id.String())
				require.Contains(t, out, "more")
				if format == "json" {
					raw, err := json.Marshal(v)
					require.NoError(t, err)
					require.Equal(t, string(raw)+"\n", out)
					continue
				}
				require.Contains(t, out, "2027-01-01T00:00:00Z")
				require.Contains(t, out, "Continuation page")
				require.Contains(t, out, "Group named")
				switch format {
				case "table":
					require.NotContains(t, out, "Administrative details")
					if action == "crypto.impact" || action == "crypto.inventory" {
						require.NotContains(t, out, "returnOrigin")
						require.Contains(t, out, "thumbprint")
						require.Contains(t, out, "123")
						require.Contains(t, out, "456")
					}
					if action == "crypto.summary" {
						require.Less(t, strings.Index(out, "ECDSA"), strings.Index(out, "RSA"))
					}
				case "html":
					require.Contains(t, out, "<!doctype html>")
					require.Contains(t, out, "@media print")
					require.NotContains(t, out, "ZgotmplZ")
					if v.Summary != nil {
						require.Contains(t, out, "<meter")
						require.Contains(t, out, "Incomplete inventory")
						require.Contains(t, out, "Indeterminate")
					}
					if action == "crypto.impact" || action == "crypto.inventory" {
						require.Contains(t, out, "<span>2027-01</span>")
						require.NotContains(t, out, "<span>2027-02</span>")
					}
				case "csv":
					rows, err := csv.NewReader(&buf).ReadAll()
					require.NoError(t, err)
					require.Contains(t, rows[0], field)
					require.Equal(t, 1, strings.Count(out, "more"))
					require.Contains(t, out, "\r\n")
					if action == "crypto.summary" {
						require.Len(t, rows, 11)
						require.Contains(t, out, "byProfile,ECDSA,4")
					} else if action == "crypto.impact" || action == "crypto.inventory" {
						require.Len(t, rows, 3)
						require.Equal(t, "123", rows[1][slices.Index(rows[0], "serial")])
						require.Equal(t, "true", rows[1][slices.Index(rows[0], "indeterminate")])
					} else {
						require.Len(t, rows, 2)
					}
				}
			}
		})
	}
}

func TestPopulationReportUntrustedLabels(t *testing.T) {
	labels := []string{"=1+2", " +2", "-1", "\t@formula", "\ufeff＝5", "simple, \"quoted\"", "<script>alert(1)</script>", "\x1b[2J\r\nnew\u202eline"}
	v := &authority.PopulationView{Action: "group.list"}
	for _, s := range labels {
		v.Groups = append(v.Groups, registry.CertificateGroup{Name: s})
	}
	for _, format := range []string{"table", "csv", "html"} {
		var out bytes.Buffer
		req := authority.PopulationRequest{Select: decision.SelectionFilter{Expression: "private marker"}}
		require.NoError(t, writePopulation(&out, v, format, req))
		require.NotContains(t, out.String(), "private marker")
		require.NotContains(t, out.String(), "\x1b")
		require.NotContains(t, out.String(), "\u202e")
		if format == "html" {
			require.NotContains(t, out.String(), "<script>")
			require.Contains(t, out.String(), "&lt;script&gt;")
			require.Contains(t, out.String(), "default-src 'none'")
			require.NotContains(t, out.String(), "src=")
		}
		if format == "csv" {
			rows, err := csv.NewReader(&out).ReadAll()
			require.NoError(t, err)
			require.Len(t, rows, len(labels)+1)
			for _, row := range rows[1:6] {
				require.True(t, strings.HasPrefix(row[3], "'"))
			}
			require.Equal(t, labels[5], rows[6][3])
		}
	}
}

type failedReportWriter struct{}

func (failedReportWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestPopulationReportBoundaries(t *testing.T) {
	req := authority.PopulationRequest{Action: "group.search"}
	v := &authority.PopulationView{Action: req.Action}
	var out bytes.Buffer
	require.NoError(t, writePopulation(&out, v, "csv", req))
	rows, err := csv.NewReader(&out).ReadAll()
	require.NoError(t, err)
	require.Len(t, rows, 1)
	emptyImpact := &authority.PopulationView{Action: "crypto.impact", Summary: &decision.ExposureSummary{Complete: true, Indeterminate: true}}
	var emptyCSV bytes.Buffer
	require.NoError(t, writePopulation(&emptyCSV, emptyImpact, "csv", authority.PopulationRequest{}))
	impactRows, err := csv.NewReader(&emptyCSV).ReadAll()
	require.NoError(t, err)
	require.Len(t, impactRows, 1)
	require.Contains(t, impactRows[0], "thumbprint")
	for _, format := range []string{"table", "html", "csv", "json"} {
		require.True(t, errors.Is(writePopulation(failedReportWriter{}, v, format, req), io.ErrClosedPipe))
	}
	v.Selection = &decision.SelectionReport{Unknown: []string{"unresolved"}}
	require.Error(t, writePopulation(&out, v, "csv", req))
	require.Empty(t, out.String())
	require.NoError(t, writePopulation(&out, v, "table", req))
	require.Contains(t, out.String(), "Selection incomplete")
	req.Action = "group.list"
	require.Error(t, writePopulation(io.Discard, v, "html", req))
}

func TestPopulationInventoryOutputEscaping(t *testing.T) {
	item := decision.ExposureItem{CN: "=1+1", Subject: "<script>unsafe</script>", SANs: []string{"URI:https://example.test/a,b", "DNS:example.test"}, IssuerDN: "bad\x1b[31m"}
	v := &authority.PopulationView{Action: "crypto.inventory", Summary: &decision.ExposureSummary{Complete: true, Total: 1}, Inventory: []decision.ExposureItem{item}}
	for _, format := range []string{"csv", "html", "table"} {
		var buf bytes.Buffer
		require.NoError(t, writePopulation(&buf, v, format, authority.PopulationRequest{Action: v.Action}))
		require.NotContains(t, buf.String(), "\x1b")
		switch format {
		case "html":
			require.NotContains(t, buf.String(), "<script>")
			require.Contains(t, buf.String(), "&lt;script&gt;")
		case "csv":
			rows, err := csv.NewReader(&buf).ReadAll()
			require.NoError(t, err)
			require.Equal(t, "'=1+1", rows[1][slices.Index(rows[0], "cn")])
			var sans []string
			require.NoError(t, json.Unmarshal([]byte(rows[1][slices.Index(rows[0], "sans")]), &sans))
			require.Equal(t, item.SANs, sans)
		}
	}
}
