// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package e2e

import (
	"go/ast"
	"go/token"
	"slices"
	"strings"
	"testing"
)

// These paths are client consumers of one authenticated administration
// route. Each flag set is compared independently in cli-options.txt.
var populationCommands = strings.Fields(`
    ca/group/create ca/group/list ca/group/show ca/group/update ca/group/rename
    ca/group/clone ca/group/disable ca/group/enable ca/group/archive ca/group/delete
    ca/group/move ca/group/split ca/group/merge ca/group/search ca/group/history
    ca/group/plan/list ca/group/plan/show ca/group/plan/approve ca/group/plan/apply
    ca/policy/show ca/policy/timeline ca/policy/evaluate ca/policy/audit ca/policy/set
    ca/policy/clear ca/policy/remove-profile ca/policy/restriction/list
    ca/policy/restriction/set ca/policy/restriction/remove ca/policy/exception/list
    ca/policy/exception/set ca/policy/exception/revoke ca/crypto/summary ca/crypto/impact ca/crypto/inventory
`)

func (i *commandInputs) populationOptions(t *testing.T, pkg string, call *ast.CallExpr, action string, flags map[string]bool, reads map[string]string) string {
	t.Helper()
	symbol := pkg + ".populationCommand"
	for _, s := range []string{
		"strings.Fields(options)", "guidedFlags(names...)", "ctx.StringSlice(flag)", "params[flag] = values[0]",
		"populationInput(action, ctx.Args().First(), params", "cautils.NewAdminClient(ctx)",
		"client.PopulationWithContext(op, request)", "writePopulation(ctx.App.Writer, view",
	} {
		if !i.has(symbol, s) {
			t.Fatalf("population command lost %s", s)
		}
	}
	if len(call.Args) != 4 {
		t.Fatal("invalid population factory arity")
	}
	options := stringValue(call.Args[3])
	if _, ok := call.Args[3].(*ast.BasicLit); !ok {
		t.Fatal("nonliteral population flags")
	}
	prefix, name, ok := strings.Cut(action, ".")
	if !ok || name == "" {
		t.Fatal("invalid population action")
	}
	switch prefix {
	case "plan":
		prefix = "group/plan"
	case "restriction", "exception":
		prefix = "policy/" + prefix
	}
	path := prefix + "/" + name
	if !slices.Contains(populationCommands, "ca/"+path) {
		t.Errorf("unreviewed population action %s", path)
	}
	proposal := false
	ast.Inspect(i.symbols[pkg+".populationProposal"].node, func(n ast.Node) bool {
		clause, ok := n.(*ast.CaseClause)
		if !ok {
			return true
		}
		for _, match := range clause.List {
			if stringValue(match) == action && len(clause.Body) == 1 && wireText(token.NewFileSet(), clause.Body[0]) == "return true" {
				proposal = true
			}
		}
		return false
	})
	i.flags(i.symbols[pkg+".guidedFlags"], flags, make(map[ast.Node]bool))
	if flags["ca-url"] && i.has(pkg+".init", "cautils.RegisterServiceFlags(cmd.Subcommands)") {
		i.flags(i.symbols["cli/utils/cautils.TransportFlags"], flags, make(map[ast.Node]bool))
	}
	for _, required := range []string{"preview", "emergency", "json"} {
		if !flags[required] {
			t.Fatalf("missing --%s declaration", required)
		}
	}
	delete(flags, "preview")
	delete(flags, "emergency")

	if proposal {
		flags["preview"] = true
		options += " reason"
	} else if action != "plan.apply" && action != "plan.approve" {
		options += " cursor limit"
	}
	if action == "restriction.set" {
		flags["emergency"] = true
	}
	for _, name := range strings.Fields(options) {
		flags[name] = true
		reads[name] = symbol
	}
	if flags["input"] || flags["access"] || flags["facts"] || flags["file"] {
		flags["max-input-bytes"] = true
		reads["max-input-bytes"] = symbol
	}
	return path
}

func (r *functionReview) reviewPopulationInterfaces(t *testing.T) {
	const registry = "certificates/db/registry"
	const authority = "certificates/authority"
	const decision = authority + "/provisioner/decision"
	r.add(t, decision, internalOnly, "the authority resolves policy using the authenticated protocol, factual key properties and the evaluation instant",
		"PopulationWindow PopulationRules.RoutingWindow PopulationGeneration EvaluatePopulation EvaluateRekeyReturn EvaluateWithPopulation PopulationDecision.Allowed ValidatePopulationPolicy ValidatePopulationRules ValidateRestrictions Restriction.MatchesUse")
	r.add(t, decision, sdkOnly, "public value decoding and algorithm inspection, without certificate issuance or policy changes",
		"ParsePopulationAlgorithm AlgorithmFamily AlgorithmComponents Window.UnmarshalJSON Restriction.UnmarshalJSON Exemption.UnmarshalJSON")
	r.add(t, decision, internalOnly, "only an authorized inventory scope can feed the filter, exposure and audit calculators",
		"NewProfileExposureReport CompileSelection SelectionMatcher.Match SelectionMatcher.Finish InventoryRow.LifetimeSeconds NewExposureReport ExposureReport.Add ExposureReport.RetainPage ExposureReport.RetainCertificatePage ExposureReport.Page ExposureReport.Result ExposureReport.ObserveGroup AuditPopulation")
	r.add(t, registry, sdkOnly, "public immutable binding metadata and group identifiers, with no independent mutation",
		"PolicyValueDigest RevisionSpec.Equal RevisionSpec.PrincipalLimit PopulationCatalog.Resolve PopulationCatalog.Rules DefaultGroupID ValidGroupName PopulationPlan.Fingerprint PopulationError.Error PopulationError.Unwrap")
	r.add(t, registry, internalOnly, "requests already authorized by the authority own group changes and inventory access",
		"Store.PopulationHistory Store.PopulationReview Store.WalkInventory Store.PopulationGenerations Store.PopulationSignerAndPath Store.IssuedProfiles Store.PreparePopulation Store.ApprovePopulation Guard.ActivatePopulation Store.CertificateGroups Store.Membership Store.GroupMembers")
	r.add(t, registry, internalOnly, "routing and signing bind approved population policy before dispatch and delivery",
		"Store.RecheckPublication Store.PreviewIssuer Store.PreviewSuccessor Store.PopulationTime Store.EvaluateAssignment Store.CheckPopulation Footprint.RecheckPopulation")
	r.add(t, registry, internalOnly, "bounded decoding and staging are internal to a single NoSQL registry transaction or preparation", "objectReader.Read preparedObject.Write")
	r.add(t, authority+".IssuerAdministration", fullAccess, "authenticated population actions with per-action authorization", "Population")
	r.add(t, "cli/flags", localOnly, "parse single optional group and generation values before building an authorized request", "ParseIssuerSelection")
	r.add(t, authority+".Authority", fullAccess, "native sign route, SDK and CA certificate and sign commands accept a provisioner-bound group selector", "SignRoutedWithPopulation")
	r.add(t, "certificates/ca.AdminClient", fullAccess, "authenticated administration of groups, policies, inventory and exact plan activation", "PopulationWithContext")
	r.add(t, "cli/command/ca", fullAccess, "online population command constructors bind each reviewed action to the administration SDK",
		"populationGroupCommand populationPolicyCommand populationCryptoCommand")
}
