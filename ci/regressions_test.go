// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Check the sources before building the binaries. The evidence reader alone
// cannot detect a stale selector when its own tests generate events from that
// same selector. Build tags and subtests still require actual execution.
func TestRequiredRegressionDeclarations(t *testing.T) {
	shared, err := sharedRegressionSuites([]string{
		"BIGFOOT_SQL_TEST_POSTGRES_DSN=configured",
		"BIGFOOT_SQL_TEST_MYSQL_DSN=configured",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, suite := range slices.Concat(regressionSuites(), shared, populationVolumeSuites()) {
		dir := filepath.Join("..", "certificates", suite.pkg)
		if suite.pkg == "github.com/smallstep/nosql" {
			dir = filepath.Join("..", "third_party", "nosql")
		}
		checkTestDeclarations(t, dir, suite.roots)
	}
	merkle := checkpointMerkleSuite()
	checkTestDeclarations(t, filepath.Join("..", "crypto", merkle.pkg), merkle.roots)
	if len(merkle.roots) != 9 || len(merkle.leaves) != 27 {
		t.Fatalf("incomplete Merkle coverage (%d roots, %d subtests)", len(merkle.roots), len(merkle.leaves))
	}
	for _, cli := range append(populationCLISuites(), checkpointCLISuite()) {
		checkTestDeclarations(t, filepath.Join("..", "cli", cli.pkg), cli.roots)
	}
}

func checkTestDeclarations(t *testing.T, dir string, roots []string) {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(dir, "*_test.go"))
	if err != nil {
		t.Fatal(err)
	}
	declared := make(map[string]bool)
	for _, path := range paths {
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil {
				declared[fn.Name.Name] = true
			}
		}
	}
	for _, root := range roots {
		if !declared[root] {
			t.Errorf("%s: required test %s has no declaration", dir, root)
		}
	}
}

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

func TestOperatorRegressionSelection(t *testing.T) {
	for _, platform := range []string{"linux", "windows"} {
		var ca regressionSuite
		for _, suite := range regressionSuitesFor(platform) {
			if suite.pkg == "./ca" {
				ca = suite
			}
		}
		// Check the actual build constraints as well as the selector list.
		target := build.Default
		target.GOOS = platform
		for _, backend := range []string{"unix", "other"} {
			want := backend == "unix" && platform == "linux" || backend == "other" && platform == "windows"
			for _, file := range []string{"issuer_operator_" + backend + ".go", "issuer_guided_operator_" + backend + "_test.go"} {
				ok, err := target.MatchFile(filepath.Join("..", "certificates", "ca"), file)
				if err != nil || ok != want {
					t.Fatalf("%s %s selected=%v, want %v: %v", platform, file, ok, want, err)
				}
			}
		}
		const refusal = "TestIssuerGuidedOperatorUnavailable"
		if slices.Contains(ca.roots, refusal) != (platform == "windows") {
			t.Fatal(platform, "wrong operator refusal selection")
		}
		for _, positive := range []string{"TestIssuerGuidedOperatorBoundary", "TestIssuerGuidedSDK", "TestIssuerGuidedCLI"} {
			if slices.Contains(ca.roots, positive) != (platform == "linux") {
				t.Fatal(platform, "wrong operator selection", positive)
			}
		}
		if platform == "windows" {
			for _, path := range []string{"service", "SDK", "CLI"} {
				if !slices.Contains(ca.leaves, refusal+"/"+path) {
					t.Fatal("missing operator refusal", path)
				}
			}
			if len(ca.leaves) != 3+27 {
				t.Fatal("expected three refusals and all administrative transport cases")
			}
		}
	}
}

func TestRequiredRegressionSelection(t *testing.T) {
	suites := regressionSuitesFor("linux")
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

// A software-only profile must retain the same coverage. Only instrumentation
// depends on CGO. Guard each package, key entry point and leaf inventory.
func TestCheckpointRegressionSelection(t *testing.T) {
	expected := map[string]struct {
		roots, leaves int
		required      []string
	}{
		"github.com/smallstep/nosql": {1, 3, []string{"TestContextLocalWriterLifetime"}},
		"./mtc/ldp":                  {14, 13, []string{"TestClientV3SignedHTTPS", "TestV3AuthenticatedContinuity"}},
		"./mtc/truststate": {60, 569, []string{"TestContinuityCommonPrefixBoundary", "TestContinuityAuxiliaryTarget", "TestContinuityCompetition", "TestGenerationSecurityFormat", "TestContinuityAuthenticatedCut", "TestContinuityReplay", "TestContinuityPowerCut", "TestGenerationPostCommitObservation",
			"TestGenerationApplicationOutcome", "TestGenerationReadBetweenCommits", "TestGenerationDurableIssuer"}},
		"./mtc/cosign":    {2, 7, []string{"TestCheckpointNoteFraming", "FuzzCheckpointNoteFraming"}},
		"./mtc/transport": {11, 71, []string{"TestRetryEndpoint", "TestWorkerAcrossMutualTLSBoundaries", "TestC2SPMirrorOverMutualTLS", "TestMirrorFailureClassification"}},
		"./mtc/mirror":    {2, 2, []string{"TestStageCheckpointJournalUnavailable", "TestMirrorStoredDuplicateAfterRestart"}},
		"./mtc/ledger":    {4, 3, []string{"TestLDPSelectionAtomicHistory", "TestNoSQLFamilyMirrorReplacement", "TestNoSQLFamilyMirrorReplacementFailure", "TestNoSQLFamilyRotatedCheckpoint"}},
	}
	for _, s := range regressionSuites() {
		want, concurrent := expected[s.pkg]
		for _, setting := range []string{"CGO_ENABLED=0", "CGO_ENABLED=1"} {
			args := regressionTestArgs(s, []string{"GOWORK=off", setting}, "test.mod")
			if slices.Contains(args, "-race") != (concurrent && setting == "CGO_ENABLED=1") {
				t.Fatalf("%s: incorrect instrumentation for %s", s.pkg, setting)
			}
			for _, arg := range []string{"-modfile=test.mod", "-mod=readonly", "-count=1", "-json",
				"^(" + strings.Join(s.roots, "|") + ")$", s.pkg} {
				if !slices.Contains(args, arg) {
					t.Fatalf("%s: missing argument %s", s.pkg, arg)
				}
			}
		}
		if !concurrent {
			continue
		}
		delete(expected, s.pkg)
		if len(s.roots) != want.roots || len(s.leaves) != want.leaves {
			t.Fatalf("%s: unexpected coverage (%d roots, %d required subtests)", s.pkg, len(s.roots), len(s.leaves))
		}
		for _, root := range want.required {
			if !slices.Contains(s.roots, root) {
				t.Errorf("%s: missing root %s", s.pkg, root)
			}
		}
		seen := make(map[string]bool)
		for _, path := range s.leaves {
			root, leaf, ok := strings.Cut(path, "/")
			if !ok || leaf == "" || !slices.Contains(s.roots, root) || seen[path] {
				t.Errorf("%s: invalid or duplicate subtest %s", s.pkg, path)
			}
			seen[path] = true
		}
		if s.pkg == "./mtc/truststate" {
			for _, required := range []string{"TestContinuityAdditionalViews/record-stale", "TestGenerationSecurityFormat/all-foreign-markers", "TestDistributionStatementsDivergence/c2sp-public-stale-on-arrival", "TestDistributionStatementsDivergence/c2sp-private-stale-on-arrival"} {
				if !seen[required] {
					t.Errorf("missing checkpoint case %s", required)
				}
			}
			for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
				for _, source := range []string{"private", "ldp-amendment-v3"} {
					for _, action := range []string{"advanced", "confirmed"} {
						if !seen["TestGenerationApplicationOutcome/"+driver+"/"+source+"/"+action] {
							t.Errorf("missing application outcome %s/%s/%s", driver, source, action)
						}
					}
				}
				for _, scenario := range []string{"alarm-later", "alarm-acquire"} {
					if !seen["TestContinuityCompetition/"+driver+"/"+scenario] {
						t.Errorf("missing %s on %s", scenario, driver)
					}
				}
			}
		}
	}
	for pkg := range expected {
		t.Errorf("missing regression suite %s", pkg)
	}
}

func TestRegressionArtifactNames(t *testing.T) {
	shared, err := sharedRegressionSuites([]string{"BIGFOOT_SQL_TEST_POSTGRES_DSN=configured", "BIGFOOT_SQL_TEST_MYSQL_DSN=configured"})
	if err != nil {
		t.Fatal(err)
	}
	suites := append(regressionSuites(), shared...)
	suites = append(suites, regressionSuite{pkg: "./ca", roots: []string{"TestIssuerGuidedPKCS11"}})
	seen := make(map[string]bool)
	for _, suite := range suites {
		name := regressionLogName(suite)
		if seen[name] || strings.ContainsAny(name, "/\\") || !strings.HasPrefix(name, "required-regressions-") {
			t.Fatalf("ambiguous artifact name %q", name)
		}
		seen[name] = true
	}
	if !seen["required-regressions-mtc-truststate-TestGenerationCheckpointContinuity"] {
		t.Fatal("missing named truststate artifact")
	}
}

// Keep this evidence-format check separate from the live gate. The live
// results still have to come from go test on every required driver.
func TestCheckpointLeafOmissions(t *testing.T) {
	shared, err := sharedRegressionSuites([]string{"BIGFOOT_SQL_TEST_POSTGRES_DSN=configured", "BIGFOOT_SQL_TEST_MYSQL_DSN=configured"})
	if err != nil {
		t.Fatal(err)
	}
	for _, suite := range append(slices.Concat(regressionSuites(), shared, populationVolumeSuites()), checkpointMerkleSuite()) {
		if len(suite.leaves) == 0 {
			continue
		}
		type event struct{ Action, Test string }
		var result strings.Builder
		encoder := json.NewEncoder(&result)
		emit := func(action, name string) {
			if err := encoder.Encode(event{action, name}); err != nil {
				t.Fatal(err)
			}
		}
		emit("start", "")
		for _, name := range append(slices.Clone(suite.roots), suite.leaves...) {
			emit("run", name)
			emit("pass", name)
		}
		emit("pass", "")
		if err := checkRegressionResults(result.String(), suite); err != nil {
			t.Fatal(err)
		}
		for _, name := range suite.leaves {
			quoted, err := json.Marshal(name)
			if err != nil {
				t.Fatal(err)
			}
			other := strings.ReplaceAll(result.String(), string(quoted), "\"other-case\"")
			if err := checkRegressionResults(other, suite); err == nil || !strings.Contains(err.Error(), "missing required regression "+name) {
				t.Fatalf("missing %s not rejected: %v", name, err)
			}
		}
		t.Logf("%s: rejected each of %d omissions", regressionLogName(suite), len(suite.leaves))
	}
}

func TestCheckpointCLIRequired(t *testing.T) {
	suite := checkpointCLISuite()
	if suite.pkg != "./command/certificate" || len(suite.roots) != 6 ||
		!slices.Contains(suite.roots, "TestFrozenCheckpointFile") || !slices.Contains(suite.roots, "TestGenerationOfflineContinuity") {
		t.Fatal("CLI coverage incomplete")
	}
	output := "{\"Action\":\"start\",\"Package\":\"cli\"}\n"
	const end = "{\"Action\":\"pass\",\"Package\":\"cli\"}\n"
	for _, root := range suite.roots {
		if checkRegressionResults(output+end, suite) == nil {
			t.Fatal("missing CLI test accepted")
		}
		for _, action := range []string{"run", "pass"} {
			output += "{\"Package\":\"cli\",\"Action\":\"" + action + "\",\"Test\":\"" + root + "\"}\n"
		}
	}
	if err := checkRegressionResults(output+end, suite); err != nil {
		t.Fatal(err)
	}
}

func TestModuleEvidenceBoundToPackageAndChildren(t *testing.T) {
	suites := []regressionSuite{{pkg: "./api", roots: []string{"TestRenew"}, leaves: []string{"TestRenew/required"}}}
	const pkg = "github.com/BorealCryptosystems/bigfoot-ca/certificates/api "
	const leaf = "pass " + pkg + "TestRenew/required\n"
	const root = "pass " + pkg + "TestRenew\n"
	const done = "pass " + pkg + "\n"
	const valid = leaf + root + done
	if err := checkModuleResults("certificates", "skip "+pkg+"TestOptional\n"+valid, suites); err != nil {
		t.Fatal(err)
	}
	for name, log := range map[string]string{
		"missing leaf":           root + done,
		"missing root":           leaf + done,
		"missing package":        leaf + root,
		"wrong package":          strings.Replace(valid, "/api ", "/ca ", 1),
		"duplicate":              leaf + valid,
		"duplicate package":      valid + done,
		"skipped leaf":           strings.Replace(valid, "pass", "skip", 1),
		"unlisted skipped child": "skip " + pkg + "TestRenew/other\n" + valid,
		"failed":                 strings.Replace(valid, "pass", "fail", 1),
	} {
		if checkModuleResults("certificates", log, suites) == nil {
			t.Errorf("accepted %s", name)
		}
	}
}

func TestFullRegressionPartition(t *testing.T) {
	for _, profile := range []struct{ os, cgo string }{{"linux", "1"}, {"linux", "0"}, {"windows", "0"}} {
		env := []string{"CGO_ENABLED=" + profile.cgo}
		covered := make(map[string]int)
		for _, s := range moduleRequirements("certificates", profile.os, env) {
			for _, name := range slices.Concat(s.roots, s.leaves) {
				covered[s.pkg+" "+name]++
			}
		}
		for _, s := range regressionSuitesFor(profile.os) {
			independent := s.pkg == "github.com/smallstep/nosql" || slices.Contains(regressionTestArgs(s, env, ""), "-race")
			if coveredByModule(s, env) == independent {
				t.Fatalf("wrong execution for %s on %v", s.pkg, profile)
			}
			want := 1
			if independent {
				want = 0
			}
			for _, name := range slices.Concat(s.roots, s.leaves) {
				if got := covered[s.pkg+" "+name]; got != want {
					t.Errorf("%v %s %s: got %d full requirements, want %d", profile, s.pkg, name, got, want)
				}
			}
		}
	}
}

func TestFullSLHCoverage(t *testing.T) {
	paths := make(map[string]bool)
	var real []string
	for _, module := range []string{"crypto", "certificates", "cli"} {
		for _, s := range moduleRequirements(module, "linux", []string{"CGO_ENABLED=1"}) {
			if s.pkg == "./integration/slhdsa" {
				real = append(real, s.leaves...)
				continue
			}
			for _, root := range s.roots {
				profiles := make(map[string]bool)
				for _, leaf := range s.leaves {
					if profile, ok := strings.CutPrefix(leaf, root+"/"); ok && (strings.HasPrefix(profile, "SLH-DSA-") || strings.HasPrefix(profile, "HashSLH-DSA-")) {
						profiles[profile] = true
					}
				}
				if len(profiles) == 0 {
					continue
				}
				path := module + " " + s.pkg + " " + root
				if paths[path] || len(profiles) != 24 {
					t.Fatalf("incomplete or repeated path %s (%d variants)", path, len(profiles))
				}
				paths[path] = true
			}
		}
	}
	if len(paths) != 12 || !slices.Equal(real, []string{"TestSLHRealCAProcessAndCLI/SLH-DSA-SHA2-128s", "TestSLHRealCAProcessAndCLI/HashSLH-DSA-SHA2-128s"}) {
		t.Fatalf("SLH coverage: %d paths, real processes %v", len(paths), real)
	}
}
