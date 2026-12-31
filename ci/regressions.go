// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
)

type regressionSuite struct {
	pkg    string
	roots  []string
	leaves []string
}

// These regressions run on every build profile, not just an optional full run.
// A package pass or a skipped child cannot satisfy the required coverage.
func regressionSuites() []regressionSuite {
	profiles := []string{"TestIssuerGuidedSDK/existing-target", "TestIssuerGuidedSDK/same-dn", "TestIssuerGuidedSDK/same-dn-shared", "TestIssuerGuidedCLI/same-dn"}
	for _, api := range []string{"HTTP", "SDK", "CLI"} {
		for _, policy := range []string{"implicit", "explicit-denial", "explicit-allow", "curve-denied", "curve-allowed", "size-denied", "size-allowed", "issue-denied", "issue-allowed"} {
			profiles = append(profiles, "TestIssuerAdminProfilePreviewMatrix/"+api+"/"+policy)
		}
	}
	for _, root := range []string{"TestIssuerGuidedSDK", "TestIssuerGuidedCLI/bbolt", "TestIssuerGuidedCLI/badgerv1", "TestIssuerGuidedCLI/badgerv2"} {
		profiles = append(profiles, root+"/retirement", root+"/retirement/restart")
	}
	for _, api := range []string{"SDK", "CLI"} {
		for _, engine := range []string{"bbolt", "badgerv1", "badgerv2"} {
			profiles = append(profiles, "TestIssuerGuided"+api+"/same-dn/"+engine)
		}
	}
	return []regressionSuite{
		{pkg: "./db/registry", roots: []string{"TestEnrollmentDNAuthority", "TestNosqlRegistrySnapshotWalk", "TestGuidedPlanCAS", "TestGuidedPlanProviderBinding", "TestGuidedPlanRetirement", "TestGuidedPlanVectors", "TestReplicaPreparationActivation", "TestReplicaRequirementBinding", "TestDecisionRetryBoundaries", "TestGuardDispatchCurrentAuthorization"}},
		{pkg: "./authority/config", roots: []string{"TestMTCPublicDistributionConfigValidation", "TestMTCFamilyConfiguration", "TestMTCFamilyDriverCapabilities", "TestMTCFamilyLDPSelection"}},
		{pkg: "./cmd/bigfoot-ca", roots: []string{"TestCheckConfigStartupRequirements", "TestCheckConfigMTCAuthorityIdentity", "TestCheckConfigMTCFamilyDiagnostics"}},
		{pkg: "./authority/issuers", roots: []string{"TestIssuerPublicIdentity", "TestCompositeIssuerPublicIdentity"}},
		{pkg: "./authority", roots: []string{"TestDisabledProfileDeletionRevision", "TestACMEProfilePreview", "TestACMEProfilePreviewRestrictions", "TestGuidedIssuerAssignments", "TestGuidedIssuerExceptions", "TestGuidedIssuerLifecycle", "TestGuidedIssuerResidualExceptions"}},
		{pkg: "./authority/provisioner", roots: []string{"TestX509Decision", "TestSignatureRestrictions", "TestSignatureSelectionForRecovery", "TestSignatureSelectionAndIssuanceAgree", "TestSignatureSelectionExpectedPolicy"}},
		{pkg: "./acme/db/nosql", roots: []string{"TestClassicPublicationConcurrentQuota"}},
		{pkg: "./ca", roots: []string{"TestServiceConfigurationBoundaries", "TestUnavailableIssuerCurrent", "TestMTCFamilyRuntimeRealPeers", "TestIssuerContinuityLocal", "TestIssuerContinuityRefusals", "TestIssuerTransitionBetweenPQProfiles", "TestIssuerGuidedOperatorBoundary", "TestSharedSignatureProfilePublication", "TestIssuerGuidedSDK", "TestIssuerGuidedCLI", "TestIssuerLiveTwoRevisions", "TestIssuerLiveActivationCompetition", "TestIssuerProviderLeases", "TestIssuerAdminProfileWarningDecoding", "TestIssuerAdminProfilePreviewMatrix", "TestBoundACMEParameterRestrictions", "TestBoundACMEConcurrentFinalize", "TestBoundPoPConcurrentSDK", "TestBoundPoPActiveReservation", "TestBoundACMEFinalizeAbandonmentHTTP", "TestBoundACMEFailedDepartureNotAbandoned", "TestBoundACMESchemaDiagnostic", "TestBoundACMECompletedDiagnostic", "TestMTCRevocationCLI"}, leaves: profiles},
	}
}

func runRegressionSuites(r *report, out, root string, env []string, mod string) error {
	suites := regressionSuites()
	shared, err := sharedRegressionSuites(env)
	if err != nil {
		return err
	}
	suites = append(suites, shared...)
	for _, setting := range env {
		if key, value, ok := strings.Cut(setting, "="); ok && key == "BIGFOOT_PKCS11_TEST_MODULE" && value != "" {
			suites = append(suites, regressionSuite{pkg: "./ca", roots: []string{"TestIssuerGuidedPKCS11"}})
			break
		}
	}
	for i, suite := range suites {
		pattern := "^(" + strings.Join(suite.roots, "|") + ")$"
		budget := "10m"
		if suite.pkg == "./ca" {
			// Real HTTP/SDK/CLI journeys include expensive key operations.
			// Keep their complete selection; this is a CI deadline only.
			budget = "20m"
		}
		output, err := run(r, out, fmt.Sprintf("required-regressions-%d", i), filepath.Join(root, "certificates"), env, "go",
			withModfile(mod, "test", "-mod=readonly", "-count=1", "-timeout="+budget, "-json", "-run", pattern, suite.pkg)...)
		if err != nil {
			return err
		}
		if err := checkRegressionResults(output, suite); err != nil {
			return fmt.Errorf("%s regression coverage: %w", suite.pkg, err)
		}
	}
	return nil
}

// The hosted SQL gate runs ci/issuer_sql.py with its own disposable fixtures.
// This optional selection belongs to matrix runs supplied with both DSNs.
// Shared-state qualification requires both explicitly configured, isolated
// SQL fixtures. Each backend child must pass; a skipped backend cannot be
// mistaken for active-active coverage. Ordinary software CI remains usable
// without these external services.
func sharedRegressionSuites(env []string) ([]regressionSuite, error) {
	configured := map[string]bool{}
	for _, item := range env {
		key, value, ok := strings.Cut(item, "=")
		if ok && (key == "BIGFOOT_SQL_TEST_POSTGRES_DSN" || key == "BIGFOOT_SQL_TEST_MYSQL_DSN") {
			configured[key] = value != ""
		}
	}
	pg, my := configured["BIGFOOT_SQL_TEST_POSTGRES_DSN"], configured["BIGFOOT_SQL_TEST_MYSQL_DSN"]
	if !pg && !my {
		return nil, nil
	}
	if !pg || !my {
		return nil, fmt.Errorf("shared registry qualification requires both PostgreSQL and MySQL fixtures")
	}
	// The service fixture requires an empty authority schema and removes only
	// its own tables. Run it before journal tests that retain ACME test records.
	suites := []regressionSuite{
		{pkg: "github.com/smallstep/nosql", roots: []string{"TestAtomicSQLConfirmedAbort", "TestAtomicSQLTransactionClock"}},
		{pkg: "./db/registry", roots: []string{"TestSharedEnrollmentProcesses", "TestSharedDecisionProcesses", "TestSharedCRLProcesses", "TestSharedCRLCleanupScale", "TestSharedGuardActivationSQL", "TestSharedGuardIndependentEffectsSQL", "TestSharedLateResultSQL", "TestGuidedPlanSQL"}},
		{pkg: "./ca", roots: []string{"TestIssuerGuidedSQL", "TestIssuerGuidedSameDNSQL", "TestIssuerGuidedRetirementSQL", "TestIssuerGuidedSharedSQL", "TestIssuerGuidedCatchupSQL", "TestIssuerGuidedTrafficSQL", "TestIssuerSharedServiceProcesses"}},
		{pkg: "./acme/db/nosql", roots: []string{"TestBoundSQLJournalAuthority", "TestBoundSQLServerDeadline"}},
	}
	for i := range suites {
		for _, root := range suites[i].roots {
			for _, backend := range []string{"postgresql", "mysql"} {
				suites[i].leaves = append(suites[i].leaves, root+"/"+backend)
				if root == "TestSharedEnrollmentProcesses" {
					for _, scenario := range []string{"interrupted=false", "interrupted=true", "competing-dn", "competing-import", "authority"} {
						suites[i].leaves = append(suites[i].leaves, root+"/"+backend+"/"+scenario)
					}
				}
				if root == "TestIssuerGuidedRetirementSQL" {
					suites[i].leaves = append(suites[i].leaves, root+"/"+backend+"/restart")
				}
			}
		}
	}
	return suites, nil
}

func checkRegressionResults(output string, suite regressionSuite) error {
	_, skipped, err := suiteOutcomes([]byte(output))
	if err != nil {
		return err
	}
	if len(skipped) != 0 {
		return fmt.Errorf("required regressions skipped: %v", skipped)
	}
	passed := make(map[string]bool)
	for line := range strings.SplitSeq(output, "\n") {
		if line == "" {
			continue
		}
		var event struct{ Action, Test string }
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			return err
		}
		if event.Action == "pass" {
			if passed[event.Test] {
				return fmt.Errorf("duplicate regression result %s", event.Test)
			}
			passed[event.Test] = true
		}
	}
	if len(suite.roots) == 0 {
		return fmt.Errorf("empty required regression selection")
	}
	for _, names := range [][]string{suite.roots, suite.leaves} {
		for _, name := range names {
			if !passed[name] {
				return fmt.Errorf("missing required regression %s", name)
			}
		}
	}
	return nil
}

// The full software campaign discovers every retained package instead of
// maintaining a package allow-list that silently loses newly added tests.
// Expensive issuer matrices remain in their checked partitions. External
// prerequisites are reported as skips by suiteOutcomes, never as qualification.
func runRetainedSoftwareTests(r *report, out, root string, env []string, mods map[string]string) error {
	for _, module := range []string{"crypto", "certificates", "cli", "third_party/linkedca", "third_party/nosql", "third_party/xcrypto"} {
		args := []string{"test", "-mod=readonly", "-count=1", "-json", "-parallel=4", "-timeout=45m"}
		if module == "certificates" {
			// This real-binary suite has a profile and an external TLS peer;
			// run it explicitly below instead of losing its prerequisites.
			skip := "^TestRealMLDSAStartupTLS$"
			if r.Profile == "pqc-openssl" {
				skip += "|" + engineTests
			}
			args = append(args, "-skip", skip)
		}
		if module == "cli" && r.Profile == "pqc-openssl" {
			// These real-binary matrices run in checked issuance partitions.
			args = append(args, "-skip", "^Test(ExpectedEKUACME|ACMEKEMSimpleIssuerBinary|ACMEKEMCompositeIssuerBinary|SoftKMSCompositeLifecycleCLI)$")
		}
		args = append(args, "./...")
		name := "openssl-retained-" + strings.ReplaceAll(module, "/", "-")
		if _, err := run(r, out, name, filepath.Join(root, module), env, "go", withModfile(mods[module], args...)...); err != nil {
			return err
		}
	}
	// The ephemeral driver is deliberately absent from default builds. Exercise
	// its enabled configuration explicitly, without counting external SQL skips
	// as a qualification of SQL deployments.
	memoryRoots := []string{"TestAtomicContractMemory", "TestMemoryIsolationAndLifetime",
		"TestMemoryConcurrentIncrementAndCancellation", "TestMemoryDriverBinding", "TestMemoryLegacyAtomicOperations"}
	memoryOutput, err := run(r, out, "nosql-memory-contract", filepath.Join(root, "third_party", "nosql"), env, "go",
		withModfile(mods["third_party/nosql"], "test", "-mod=readonly", "-count=1", "-json", "-tags=nosqlmemory",
			"-timeout=300s", "-run", "^("+strings.Join(memoryRoots, "|")+")$", ".")...)
	if err != nil {
		return err
	}
	if err := checkRegressionResults(memoryOutput, regressionSuite{roots: memoryRoots}); err != nil {
		return fmt.Errorf("NoSQL memory regression coverage: %w", err)
	}
	registryMemoryOutput, err := run(r, out, "registry-memory-owner", filepath.Join(root, "certificates"), env, "go",
		withModfile(mods["certificates"], "test", "-mod=readonly", "-count=1", "-json", "-tags=nosqlmemory",
			"-timeout=300s", "-run", "^(TestMemoryRegistryOwnership|TestMemoryRevisionLifecycle|TestMemoryEnrollmentDNAuthority)$", "./db/registry")...)
	if err != nil {
		return err
	}
	if err := checkRegressionResults(registryMemoryOutput, regressionSuite{roots: []string{"TestMemoryRegistryOwnership", "TestMemoryRevisionLifecycle", "TestMemoryEnrollmentDNAuthority"}}); err != nil {
		return fmt.Errorf("registry memory ownership coverage: %w", err)
	}
	revocationMemoryOutput, err := run(r, out, "ephemeral-revocation-refusal", filepath.Join(root, "certificates"), env, "go",
		withModfile(mods["certificates"], "test", "-mod=readonly", "-count=1", "-json", "-tags=nosqlmemory",
			"-timeout=300s", "-run", "^TestEphemeralClientRevocationRefused$", "./db")...)
	if err != nil {
		return err
	}
	if err := checkRegressionResults(revocationMemoryOutput, regressionSuite{roots: []string{"TestEphemeralClientRevocationRefused"}}); err != nil {
		return fmt.Errorf("ephemeral revocation refusal coverage: %w", err)
	}
	if _, err := run(r, out, "openssl-retained-jwx-peer", filepath.Join(root, "ci", "interop", "jwx"), env, "go", "test", "-mod=readonly", "-count=1", "-json", "-timeout=10m", "./..."); err != nil {
		return err
	}
	return runMLDSAIntegration(r, out, root, env, mods["certificates"])
}

func runMLDSAIntegration(r *report, out, root string, env []string, mod string) error {
	var peer string
	for _, entry := range env {
		if value, ok := strings.CutPrefix(entry, "BIGFOOT_OPENSSL_BIN="); ok {
			peer = value
		}
	}
	if runtime.GOOS == "linux" && peer == "" {
		r.Commands = append(r.Commands, commandResult{
			Name: "mldsa-real-peer", Skipped: []string{"TestRealMLDSAStartupTLS: BIGFOOT_OPENSSL_BIN with ML-DSA support is required"},
		})
		return nil
	}
	for _, profile := range []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"} {
		output, err := run(r, out, "required-regressions-real-"+profile, filepath.Join(root, "certificates"),
			setEnv(env, "BIGFOOT_TEST_MLDSA_PROFILE", profile), "go",
			withModfile(mod, "test", "-mod=readonly", "-count=1", "-json", "-timeout=10m", "-run", "^TestRealMLDSAStartupTLS$", "./integration/mldsa")...)
		if err != nil {
			return err
		}
		if err := checkRegressionResults(output, regressionSuite{roots: []string{"TestRealMLDSAStartupTLS"}}); err != nil {
			return err
		}
	}
	return nil
}
