// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"strings"
	"testing"
)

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
		if s.pkg == "./ca" && len(s.leaves) != 27 {
			t.Fatal("missing administrative transport cases")
		}
	}
	for _, root := range []string{"TestIssuerLiveTwoRevisions", "TestIssuerLiveActivationCompetition", "TestIssuerProviderLeases", "TestMTCFamilyDriverCapabilities", "TestACMEProfilePreviewRestrictions", "TestIssuerAdminProfilePreviewMatrix", "TestBoundACMEParameterRestrictions", "TestClassicPublicationConcurrentQuota", "TestBoundACMEConcurrentFinalize", "TestBoundPoPConcurrentSDK", "TestBoundPoPActiveReservation", "TestBoundACMEFinalizeAbandonmentHTTP", "TestBoundACMESchemaDiagnostic", "TestMTCRevocationCLI"} {
		if !seen[root] {
			t.Fatal("missing regression", root)
		}
	}
}
