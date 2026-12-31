// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"slices"
	"strings"
	"testing"
)

func TestSharedRegressionSelection(t *testing.T) {
	if suites, err := sharedRegressionSuites(nil); err != nil || len(suites) != 0 {
		t.Fatal("external fixtures became implicit")
	}
	pg := "BIGFOOT_SQL_TEST_POSTGRES_DSN=configured"
	my := "BIGFOOT_SQL_TEST_MYSQL_DSN=configured"
	for _, partial := range [][]string{{pg}, {my}} {
		if _, err := sharedRegressionSuites(partial); err == nil {
			t.Fatal("partial SQL coverage accepted")
		}
	}
	suites, err := sharedRegressionSuites([]string{pg, my})
	if err != nil || len(suites) != 4 {
		t.Fatal("shared suites missing", err)
	}
	for _, suite := range suites {
		expected := 2 * len(suite.roots)
		if suite.pkg == "./db/registry" {
			for _, engine := range []string{"postgresql", "mysql"} {
				for _, scenario := range []string{"interrupted=false", "interrupted=true", "competing-dn", "competing-import", "authority"} {
					if !slices.Contains(suite.leaves, "TestSharedEnrollmentProcesses/"+engine+"/"+scenario) {
						t.Fatal("missing enrollment case", engine, scenario)
					}
					expected++
				}
			}
		}
		if suite.pkg == "./ca" {
			if !slices.Contains(suite.roots, "TestIssuerGuidedSameDNSQL") || !slices.Contains(suite.roots, "TestIssuerGuidedRetirementSQL") {
				t.Fatal("missing SQL continuity or retirement suite")
			}
			for _, backend := range []string{"postgresql", "mysql"} {
				if !slices.Contains(suite.leaves, "TestIssuerGuidedRetirementSQL/"+backend+"/restart") {
					t.Fatal("missing retirement restart", backend)
				}
				expected++
			}
		}
		if len(suite.leaves) != expected {
			t.Fatal("backend outcomes missing")
		}
		for _, root := range suite.roots {
			for _, backend := range []string{"postgresql", "mysql"} {
				found := false
				for _, leaf := range suite.leaves {
					found = found || leaf == root+"/"+backend
				}
				if !found {
					t.Fatal("required backend missing", root, backend)
				}
			}
		}
	}
}

func TestRequiredRegressionEvidence(t *testing.T) {
	const complete = `{"Action":"start","Package":"ca"}
{"Action":"run","Package":"ca","Test":"TestPreview"}
{"Action":"run","Package":"ca","Test":"TestPreview/CLI"}
{"Action":"pass","Package":"ca","Test":"TestPreview/CLI"}
{"Action":"pass","Package":"ca","Test":"TestPreview"}
{"Action":"pass","Package":"ca"}
`
	suite := regressionSuite{roots: []string{"TestPreview"}, leaves: []string{"TestPreview/CLI"}}
	if err := checkRegressionResults(complete, suite); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		strings.ReplaceAll(complete, "TestPreview/CLI", "TestPreview/HTTP"),
		strings.Replace(complete, `"Action":"pass","Package":"ca","Test":"TestPreview/CLI"`, `"Action":"skip","Package":"ca","Test":"TestPreview/CLI"`, 1),
		strings.Replace(complete, `"Action":"pass","Package":"ca","Test":"TestPreview/CLI"`, `"Action":"fail","Package":"ca","Test":"TestPreview/CLI"`, 1),
		"{\"Action\":\"start\",\"Package\":\"ca\"}\n{\"Action\":\"pass\",\"Package\":\"ca\"}\n",
		complete + complete,
	} {
		if checkRegressionResults(bad, suite) == nil {
			t.Fatal("accepted incomplete regression evidence")
		}
	}
}

func TestRequiredRegressionSelection(t *testing.T) {
	suites := regressionSuites()
	seen := make(map[string]bool)
	for _, s := range suites {
		if len(s.roots) == 0 {
			t.Fatal("empty suite")
		}
		for _, root := range s.roots {
			if seen[root] {
				t.Fatal("duplicate root", root)
			}
			seen[root] = true
		}
		if s.pkg == "./ca" {
			required := make(map[string]bool)
			for _, leaf := range s.leaves {
				if required[leaf] {
					t.Fatal("duplicate regression case", leaf)
				}
				required[leaf] = true
			}
			for _, path := range []string{"SDK", "CLI/bbolt", "CLI/badgerv1", "CLI/badgerv2"} {
				root := "TestIssuerGuided" + path + "/retirement"
				if !required[root] || !required[root+"/restart"] {
					t.Fatal("missing retirement cases", root)
				}
				delete(required, root)
				delete(required, root+"/restart")
			}
			for _, path := range []string{"SDK", "CLI"} {
				leaf := "TestIssuerGuided" + path + "/same-dn"
				if !required[leaf] {
					t.Fatal("missing continuity rotation", leaf)
				}
				delete(required, leaf)
				for _, engine := range []string{"bbolt", "badgerv1", "badgerv2"} {
					which := leaf + "/" + engine
					if !required[which] {
						t.Fatal("missing continuity engine", which)
					}
					delete(required, which)
				}
			}
			if !required["TestIssuerGuidedSDK/same-dn-shared"] {
				t.Fatal("missing shared-list continuity")
			}
			delete(required, "TestIssuerGuidedSDK/same-dn-shared")
			if !required["TestIssuerGuidedSDK/existing-target"] {
				t.Fatal("missing existing target coverage")
			}
			delete(required, "TestIssuerGuidedSDK/existing-target")
			if len(required) != 27 {
				t.Fatal("missing administrative transport cases")
			}
		}
	}
	for _, root := range []string{"TestEnrollmentDNAuthority", "TestIssuerTransitionBetweenPQProfiles", "TestIssuerLiveTwoRevisions", "TestIssuerLiveActivationCompetition", "TestIssuerProviderLeases", "TestMTCFamilyDriverCapabilities", "TestACMEProfilePreviewRestrictions", "TestIssuerAdminProfilePreviewMatrix", "TestBoundACMEParameterRestrictions", "TestClassicPublicationConcurrentQuota", "TestBoundACMEConcurrentFinalize", "TestBoundPoPConcurrentSDK", "TestBoundPoPActiveReservation", "TestBoundACMEFinalizeAbandonmentHTTP", "TestBoundACMESchemaDiagnostic", "TestMTCRevocationCLI"} {
		if !seen[root] {
			t.Fatal("missing regression", root)
		}
	}
}
