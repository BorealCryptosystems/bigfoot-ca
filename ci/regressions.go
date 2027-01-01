// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"runtime"
	"slices"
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
	return regressionSuitesFor(runtime.GOOS)
}

func regressionSuitesFor(goos string) []regressionSuite {
	// Match the ownership and locking backends in ca/issuer_operator_*.go.
	// Unsupported platforms must demonstrate refusal on all three paths.
	caRoots := []string{
		"TestFailedSLHReloadRetainsClassicAndACME",
		"TestSQLRoleRejectsEmbeddedStoreMigrationMarker",
		"TestServiceConfigurationBoundaries",
		"TestUnavailableIssuerCurrent",
		"TestMTCFamilyRuntimeRealPeers",
		"TestMTCLDPColdRestart",
		"TestMTCIndependentLDPSelection",
		"TestGenerationRetrieveCLIRealACMELDP",
		"TestIssuerContinuityLocal",
		"TestIssuerContinuityRefusals",
		"TestIssuerTransitionBetweenPQProfiles",
		"TestSharedSignatureProfilePublication",
		"TestIssuerLiveTwoRevisions",
		"TestIssuerLiveActivationCompetition",
		"TestIssuerProviderLeases",
		"TestIssuerAdminProfileWarningDecoding",
		"TestIssuerAdminProfilePreviewMatrix",
		"TestBoundACMEParameterRestrictions",
		"TestBoundACMEConcurrentFinalize",
		"TestBoundPoPConcurrentSDK",
		"TestBoundPoPActiveReservation",
		"TestBoundACMEFinalizeAbandonmentHTTP",
		"TestBoundACMEFailedDepartureNotAbandoned",
		"TestBoundACMESchemaDiagnostic",
		"TestBoundACMECompletedDiagnostic",
		"TestMTCRevocationCLI",
	}
	var profiles []string
	switch goos {
	case "linux", "android", "darwin", "ios", "freebsd", "netbsd", "openbsd", "dragonfly":
		caRoots = append(caRoots, "TestIssuerGuidedOperatorBoundary", "TestIssuerGuidedSDK", "TestIssuerGuidedCLI")
		profiles = []string{"TestIssuerGuidedSDK/existing-target", "TestIssuerGuidedSDK/same-dn", "TestIssuerGuidedSDK/same-dn-shared", "TestIssuerGuidedCLI/same-dn"}
		for _, root := range []string{"TestIssuerGuidedSDK", "TestIssuerGuidedCLI/bbolt", "TestIssuerGuidedCLI/badgerv1", "TestIssuerGuidedCLI/badgerv2"} {
			profiles = append(profiles, root+"/retirement", root+"/retirement/restart")
		}
		for _, api := range []string{"SDK", "CLI"} {
			for _, engine := range []string{"bbolt", "badgerv1", "badgerv2"} {
				profiles = append(profiles, "TestIssuerGuided"+api+"/same-dn/"+engine)
			}
		}
	default:
		const refusal = "TestIssuerGuidedOperatorUnavailable"
		caRoots = append(caRoots, refusal)
		profiles = []string{refusal + "/service", refusal + "/SDK", refusal + "/CLI"}
	}
	for _, api := range []string{"HTTP", "SDK", "CLI"} {
		for _, policy := range []string{"implicit", "explicit-denial", "explicit-allow", "curve-denied", "curve-allowed", "size-denied", "size-allowed", "issue-denied", "issue-allowed"} {
			profiles = append(profiles, "TestIssuerAdminProfilePreviewMatrix/"+api+"/"+policy)
		}
	}
	drivers := []string{"bbolt", "badgerv1", "badgerv2"}
	channels := []string{"c2sp-public", "c2sp-private", "ldp-amendment-v3", "files"}
	var checkpoints, writerLifetimes []string
	for _, driver := range drivers {
		writerLifetimes = append(writerLifetimes, "TestContextLocalWriterLifetime/"+driver)
		for _, step := range []string{"sdk-policy", "sdk-exact", "sdk-exact-long", "sdk-pmax", "sdk-new-view", "sdk-third-recovery", "sdk-abort", "sdk-partial", "sdk-observation"} {
			checkpoints = append(checkpoints, "TestContinuityRecoveryApproval/"+driver+"/"+step)
		}
		checkpoints = append(checkpoints,
			"TestContinuityRecoveryApproval/"+driver+"/continuous",
			"TestContinuityRecoveryApproval/"+driver+"/capacity",
			"TestGenerationSubmissionOutcome/"+driver,
			"TestGenerationLocalExpiryBetweenWrites/"+driver,
			"TestGenerationCheckpointContinuity/"+driver,
			"TestGenerationClockedBootstrap/"+driver,
			"TestGenerationConservativeConcurrentAcquisition/"+driver,
			"TestGenerationPostCommitObservation/"+driver+"/ldp-amendment-v3-current",
		)
		for _, source := range []string{"private", "ldp-amendment-v3"} {
			for _, outcome := range []string{"advanced", "confirmed"} {
				checkpoints = append(checkpoints, "TestGenerationApplicationOutcome/"+driver+"/"+source+"/"+outcome)
			}
		}
		for _, event := range []string{"older", "crl", "policy", "alarm", "file-alarm", "bounded", "alarm-bounded",
			"older-alarm", "alarm-cancel", "alarm-policy", "alarm-later", "alarm-acquire", "alarm-invalid-subtree", "prefix-below-head", "prefix-equal-head", "prefix-leaf", "prefix-committed", "prefix", "prefix-third", "prefix-crl", "prefix-policy"} {
			checkpoints = append(checkpoints, "TestContinuityCompetition/"+driver+"/"+event)
		}
		for _, event := range []string{"head", "policy", "crl", "exhausted", "deadline", "canceled"} {
			checkpoints = append(checkpoints, "TestGenerationReadBetweenCommits/"+driver+"/"+event)
		}
		for _, stage := range []string{"valid", "missing", "optional", "swapped"} {
			checkpoints = append(checkpoints, "TestGenerationDurableIssuer/"+driver+"/"+stage)
		}
		for _, source := range []string{"files", "ldp-amendment-v3"} {
			for _, stage := range []string{"readback", "clock", "cancel-readback", "cancel-clock",
				"readback-crl", "readback-policy", "readback-alarm", "clock-crl", "clock-policy", "clock-alarm",
				"unchanged", "successor-clock"} {
				checkpoints = append(checkpoints, "TestGenerationPostCommitObservation/"+driver+"/"+source+"-"+stage)
			}
		}
		for _, event := range []string{"changed", "appeared", "disappeared", "exhausted"} {
			checkpoints = append(checkpoints, "TestContinuityCaptureInterleaving/"+driver+"/"+event)
		}
	}
	for _, source := range channels {
		for _, shape := range []string{"direct", "partition", "two-steps"} {
			checkpoints = append(checkpoints, "TestContinuityCrossAnnex/"+source+"_"+shape)
		}
		for _, destination := range channels {
			checkpoints = append(checkpoints, "TestContinuityCrossChannelPairs/"+source+"_to_"+destination)
		}
		if source != "ldp-amendment-v3" {
			for _, scenario := range []string{"absent", "valid", "invalid", "expired", "future", "hidden", "duplicate", "malformed", "mandatory-invalid", "threshold-invalid", "threshold-expired", "optional-fork"} {
				checkpoints = append(checkpoints, "TestContinuityStrictOptional/"+source+"/"+scenario)
			}
		}
	}
	for _, scenario := range []string{"valid", "optional-expired", "optional-exact-expiry", "optional-future", "optional-bad-signature", "required-absent", "required-bad-signature", "threshold-insufficient", "threshold-expired", "duplicate", "unordered", "optional-zero-time", "optional-truncated"} {
		checkpoints = append(checkpoints, "TestContinuityQuorum/"+scenario)
	}
	for _, scenario := range []string{"read", "inspect", "publish"} {
		checkpoints = append(checkpoints, "TestGenerationReadBetweenCommits/"+scenario)
	}
	for _, days := range []int{1, 7, 30, 90, 180, 365, 730} {
		checkpoints = append(checkpoints, fmt.Sprintf("TestContinuityDomainsLongAbsence/%d-days", days))
	}
	for _, cadence := range []string{"5m0s", "15m0s", "1h0m0s"} {
		checkpoints = append(checkpoints, "TestContinuityDomainsCadences/"+cadence)
	}
	for _, scenario := range []string{"count-zero", "count-above-heads", "count-mismatch", "extra-byte", "version-three", "same-roots", "size-zero", "size-overflow", "unknown-log"} {
		checkpoints = append(checkpoints, "TestContinuityAlertEncodingV2/"+scenario)
	}
	for _, source := range []string{"files", "c2sp-private", "c2sp-public", "ldp-amendment-v3"} {
		checkpoints = append(checkpoints, "TestContinuityAdditionalViews/frozen-"+source)
	}
	for _, source := range []string{"c2sp-private", "c2sp-public"} {
		checkpoints = append(checkpoints, "TestContinuityStrictOptional/"+source+"-exact-age", "TestDistributionStatementsDivergence/"+source+"-aged-during-comparison")
	}
	for _, reason := range []string{"signature", "expired", "future", "quorum", "source", "digest", "version", "instance", "number"} {
		checkpoints = append(checkpoints, "TestContinuityAdditionalViews/reject-"+reason)
	}
	checkpoints = append(checkpoints, "TestContinuityAdditionalViews/files-reference-only-after-restart", "TestContinuityAdditionalViews/files-policy-after-restart", "TestContinuityIndependentLogs/advance", "TestContinuityIndependentLogs/alarm")
	transportCases := []string{
		"TestC2SPMirrorOverMutualTLS/refused_note/duplicate", "TestC2SPMirrorOverMutualTLS/refused_note/space",
		"TestC2SPMirrorOverMutualTLS/unavailable_store",
		"TestGenerationUpdateMutualTLS/SPKI", "TestGenerationUpdateMutualTLS/digest", "TestGenerationUpdateMutualTLS/version",
		"TestGenerationUpdateMutualTLS/origin", "TestGenerationUpdateMutualTLS/role", "TestGenerationUpdateMutualTLS/mode",
	}
	for _, scenario := range []string{"stage_integrity", "pending", "latest", "package_storage", "package_race",
		"final_storage", "final_race", "final_integrity", "subtree_storage", "subtree_proof"} {
		transportCases = append(transportCases, "TestMirrorFailureClassification/"+scenario)
	}
	for _, driver := range drivers {
		transportCases = append(transportCases,
			"TestWorkerAcrossMutualTLSBoundaries/generation_LDP_v3/interruption/"+driver,
			"TestWorkerAcrossMutualTLSBoundaries/generation_LDP_v3/leaf-refusal/"+driver,
		)
	}
	for _, scenario := range []string{"versioned_mirror_trust", "versioned_mirror_trust/no_distribution_permission", "versioned_mirror_trust/higher_quorum", "versioned_mirror_trust/additional_required_signer",
		"generation_LDP_v3", "generation_LDP_v3/interruption", "generation_LDP_v3/authenticated-fork-bad-proof", "generation_LDP_v3/first-expires-during-fetch", "generation_LDP_v3/evidence-budget", "generation_LDP_v3/policy-deadline", "generation_LDP_v3/revoked-before-network",
		"generation_LDP_v3/caller-deadline", "generation_LDP_v3/leaf-refusal", "generation_LDP_v3/duplicate", "generation_LDP_v3/skew",
		"private_witness/no_issuer", "private_signed_fork", "private_optional_fork", "private_age", "private_witness/absent", "private_witness/valid", "private_witness/invalid", "private_witness/duplicate", "private_witness/expired", "private_witness/future", "private_witness/three_vote_limit",
		"continuity/same_note_fork", "continuity/distinct_fork", "continuity/above_head", "continuity/optional_invalid_fork", "continuity/optional_invalid_ca", "continuity/public_age", "continuity/local_deadline"} {
		transportCases = append(transportCases, "TestWorkerAcrossMutualTLSBoundaries/"+scenario)
	}
	return []regressionSuite{
		{pkg: "github.com/smallstep/nosql", roots: []string{"TestContextLocalWriterLifetime"}, leaves: writerLifetimes},
		{pkg: "./mtc/ldp", roots: []string{"TestRequestV3CanonicalAndBounded", "TestResponseV3ProofPresenceAndLimits", "TestObjectV3IndependentWire", "TestObjectV3EncodingBounds", "TestObjectV3PathsAndRequests", "TestObjectV3SnapshotBinding", "TestObjectV3PartialIndex", "TestObjectV3GeometryBudget", "TestLDPVotesV3", "TestClientV3HTTPS", "TestClientV3BodyCloseFailure", "TestV3AdmissionWindow", "TestV3AuthenticatedContinuity", "TestClientV3SignedHTTPS"}},
		{pkg: "./mtc/truststate", roots: []string{"TestGenerationCheckpointContinuity", "TestGenerationClockedBootstrap", "TestGenerationWitnessAndPredecessorAreIndependent", "TestGenerationCheckpointConflictAboveHead", "TestContinuityCrossRestart", "TestContinuityCrossChannelPairs", "TestContinuityCrossAnnex", "TestContinuityCrossOlderCertificate", "TestContinuityCrossDifferentIntermediate", "TestGenerationConservativeConcurrentAcquisition", "TestGenerationSubmissionOutcome", "TestContinuityCompetition", "TestContinuityDomainsCadences", "TestContinuityDomainsAliasesAndReplacement", "TestContinuityDomainsLongAbsence", "TestContinuityRestoreOneDomain", "TestDivergenceExpiredAtCommit", "TestDistributionStatementsDivergence", "TestGenerationCaptureRejectsForeignKey", "TestConflictRecordPreservesFloor", "TestContinuityQuorum", "TestContinuityQuorumExpiresBeforeCommit", "TestGenerationLocalExpiryBetweenWrites", "TestContinuityStrictOptional", "TestContinuityIndependentLogs", "TestContinuityAlertEncodingV2", "TestContinuityCaptureInterleaving", "TestContinuityReferenceOnly", "TestContinuityNilFreshness", "TestGenerationPostCommitObservation", "TestGenerationReadBetweenCommits", "TestGenerationApplicationOutcome", "TestGenerationDurableIssuer", "TestContinuityOptIn", "TestContinuityAlarmBudget", "TestContinuityConflictAppendix", "TestContinuityProtectedViews", "TestContinuityAdditionalViews", "TestContinuityRecoveryApproval", "TestGenerationContinuityFromRealJournal"}, leaves: checkpoints},
		{pkg: "./mtc/cosign", roots: []string{"TestCheckpointNoteFraming", "FuzzCheckpointNoteFraming"}, leaves: []string{"TestCheckpointNoteFraming/framing", "TestCheckpointNoteFraming/duplicate_before_key", "FuzzCheckpointNoteFraming/seed#0", "FuzzCheckpointNoteFraming/seed#1", "FuzzCheckpointNoteFraming/seed#2", "FuzzCheckpointNoteFraming/seed#3", "FuzzCheckpointNoteFraming/seed#4"}},
		{pkg: "./mtc/transport", roots: []string{"TestCheckpointSignatureFreshness", "TestRetryEndpoint", "TestContinuityObjectRetrieval", "TestAcquisitionTime", "TestGenerationUpdateMutualTLS", "TestGenerationUpdateServiceKeyBinding", "TestWorkerAcrossMutualTLSBoundaries", "TestC2SPMirrorOverMutualTLS", "TestMirrorFailureClassification"}, leaves: transportCases},
		{pkg: "./mtc/mirror", roots: []string{"TestStageCheckpointJournalUnavailable", "TestMirrorStoredDuplicateAfterRestart"},
			leaves: []string{"TestMirrorStoredDuplicateAfterRestart/issuer", "TestMirrorStoredDuplicateAfterRestart/mirror"}},
		{pkg: "./mtc/ledger", roots: []string{"TestLDPSelectionAtomicHistory", "TestNoSQLFamilyMirrorReplacement", "TestNoSQLFamilyMirrorReplacementFailure", "TestNoSQLFamilyRotatedCheckpoint"},
			leaves: []string{"TestNoSQLFamilyRotatedCheckpoint/bbolt", "TestNoSQLFamilyRotatedCheckpoint/badger", "TestNoSQLFamilyRotatedCheckpoint/badgerv2"}},
		{pkg: "./db/registry", roots: []string{"TestEnrollmentDNAuthority", "TestNosqlRegistrySnapshotWalk", "TestGuidedPlanCAS", "TestGuidedPlanProviderBinding", "TestGuidedPlanRetirement", "TestGuidedPlanVectors", "TestReplicaPreparationActivation", "TestReplicaRequirementBinding", "TestDecisionRetryBoundaries", "TestGuardDispatchCurrentAuthorization"}},
		{pkg: "./authority/config", roots: []string{"TestMTCPublicDistributionConfigValidation", "TestMTCFamilyConfiguration", "TestMTCFamilyDriverCapabilities", "TestMTCFamilyLDPSelection"}},
		{pkg: "./cmd/bigfoot-ca", roots: []string{"TestCheckConfigStartupRequirements", "TestCheckConfigMTCAuthorityIdentity", "TestCheckConfigMTCFamilyDiagnostics"}},
		{pkg: "./authority/issuers", roots: []string{"TestIssuerPublicIdentity", "TestCompositeIssuerPublicIdentity"}},
		{pkg: "./authority", roots: []string{"TestDisabledProfileDeletionRevision", "TestACMEProfilePreview", "TestACMEProfilePreviewRestrictions", "TestGuidedIssuerAssignments", "TestGuidedIssuerExceptions", "TestGuidedIssuerLifecycle", "TestGuidedIssuerResidualExceptions"}},
		{pkg: "./authority/provisioner", roots: []string{"TestX509Decision", "TestSignatureRestrictions", "TestSignatureSelectionForRecovery", "TestSignatureSelectionAndIssuanceAgree", "TestSignatureSelectionExpectedPolicy"}},
		{pkg: "./acme/db/nosql", roots: []string{"TestClassicPublicationConcurrentQuota"}},
		{pkg: "./ca", roots: caRoots, leaves: profiles},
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
	return runRequiredRegressions(r, out, root, env, mod, suites)
}

// The CLI is a distinct Go module, outside the certificates test selection.
func checkpointCLISuite() regressionSuite {
	return regressionSuite{pkg: "./command/certificate", roots: []string{
		"TestGenerationPolicyComparison", "TestGenerationSourceSelection",
		"TestGenerationSourceControls", "TestGenerationCheckpointCLI",
	}}
}

func regressionTestArgs(suite regressionSuite, env []string, mod string) []string {
	args := []string{"test", "-mod=readonly", "-count=1"}
	budget := "10m"
	switch suite.pkg {
	case "github.com/smallstep/nosql", "./mtc/ldp", "./mtc/truststate", "./mtc/cosign", "./mtc/transport", "./mtc/ledger", "./mtc/mirror":
		// Only the Linux CGO profile supports the race detector.
		if slices.Contains(env, "CGO_ENABLED=1") {
			args = append(args, "-race")
		}
	case "./ca":
		// Real HTTP/SDK/CLI journeys include expensive key operations.
		// Keep their complete selection; this is a CI deadline only.
		budget = "20m"
	}
	pattern := "^(" + strings.Join(suite.roots, "|") + ")$"
	args = append(args, "-timeout="+budget, "-json", "-run", pattern, suite.pkg)
	return withModfile(mod, args...)
}

// Keep artifact names stable when suites are reordered. Distinct roots
// separate ordinary, shared-service and hardware suites for the same package.
func regressionLogName(suite regressionSuite) string {
	pkg := strings.ReplaceAll(strings.TrimPrefix(suite.pkg, "./"), "/", "-")
	return "required-regressions-" + pkg + "-" + suite.roots[0]
}

func runRequiredRegressions(r *report, out, root string, env []string, mod string, suites []regressionSuite) error {
	names := make(map[string]bool)
	for _, suite := range suites {
		if len(suite.roots) == 0 {
			return fmt.Errorf("empty regression suite for %s", suite.pkg)
		}
		name := regressionLogName(suite)
		if names[name] {
			return fmt.Errorf("duplicate regression artifact %s", name)
		}
		names[name] = true
		output, err := run(r, out, name, filepath.Join(root, "certificates"), env, "go",
			regressionTestArgs(suite, env, mod)...)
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
	checkpointMemoryOutput, err := run(r, out, "ephemeral-checkpoint-refusal", filepath.Join(root, "certificates"), env, "go",
		withModfile(mods["certificates"], "test", "-mod=readonly", "-count=1", "-json", "-tags=nosqlmemory",
			"-timeout=300s", "-run", "^TestContinuityDurableScope$", "./mtc/truststate")...)
	if err != nil {
		return err
	}
	if err := checkRegressionResults(checkpointMemoryOutput, regressionSuite{roots: []string{"TestContinuityDurableScope"}, leaves: []string{"TestContinuityDurableScope/memory", "TestContinuityDurableScope/unknown"}}); err != nil {
		return fmt.Errorf("ephemeral checkpoint refusal coverage: %w", err)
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
