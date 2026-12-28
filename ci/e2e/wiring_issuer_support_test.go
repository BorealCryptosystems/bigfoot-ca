// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package e2e

import (
	"go/ast"
	"testing"
)

func TestIssuerSupportingInventory(t *testing.T) {
	r := reviewedFunctions(t)
	for key, want := range map[string]functionClass{
		"certificates/authority/admin.Error.Unwrap":                         sdkOnly,
		"certificates/authority/admin/db/nosql.DB.PrepareEnrollmentUpdate":  internalOnly,
		"certificates/authority/admin/db/nosql.DB.PrepareProfileUpdate":     internalOnly,
		"certificates/authority/admin/db/nosql.AddInitialAdministration":    internalOnly,
		"certificates/authority/config.ParseIssuerPlan":                     localOnly,
		"certificates/authority/config.Config.HasIssuerPlan":                localOnly,
		"certificates/authority/config.Config.ConfiguredIssuerPlan":         localOnly,
		"certificates/authority/config.IssuerPlan.PrepareRevision":          localOnly,
		"certificates/authority/config.IssuerPlan.Prepare":                  localOnly,
		"certificates/authority/config.IssuerPlan.Spec":                     sdkOnly,
		"certificates/authority/provisioner/decision.Evaluate":              internalOnly,
		"certificates/authority/provisioner/decision.EvaluateBoth":          internalOnly,
		"certificates/authority/provisioner/decision.CompareSubjectKeys":    internalOnly,
		"certificates/authority/provisioner/decision.ExtendedUsages":        internalOnly,
		"certificates/authority/provisioner/decision.ParseSigningKey":       internalOnly,
		"certificates/authority/provisioner/decision.ParseSingleSigner":     internalOnly,
		"certificates/authority/provisioner/decision.Algorithm.ValidSigner": internalOnly,
		"certificates/authority/provisioner/decision.Policy.ValidRow":       internalOnly,
		"certificates/authority/provisioner/decision.Result.Allowed":        internalOnly,
		"certificates/internal/mandate.Bind":                                internalOnly,
		"certificates/internal/mandate.Lookup":                              internalOnly,
		"certificates/internal/mandate.AfterChallenge":                      internalOnly,
		"certificates/internal/mandate.BindSCEP":                            internalOnly,
	} {
		got, ok := r.decisions[key]
		if !ok || got.class != want || got.reason == "" {
			t.Errorf("%s: got %v, want %s with rationale", key, got, want)
		}
	}
}

func TestIssuerSupportingInventoryRejectsUnreviewed(t *testing.T) {
	for _, entry := range []struct{ pkg, receiver string }{
		{"certificates/authority/config", "IssuerPlan"},
		{"certificates/authority/provisioner/decision", "Policy"},
		{"certificates/authority/provisioner/decision", "Result"},
		{"certificates/internal/mandate", ""},
	} {
		declaration := "func NewOperation() {}"
		if entry.receiver != "" {
			declaration = "func (r *" + entry.receiver + ") NewOperation() {}"
		}
		files, tree := fixtureAST(t, "package candidate\n"+declaration)
		fn := tree.Decls[0].(*ast.FuncDecl)
		r := functionReview{groups: map[string]bool{entry.pkg: true}}
		receiver := entry.receiver
		if receiver != "" {
			receiver += "."
		}
		if got := r.classify(entry.pkg, receiver, fn, files); got.class != unwired {
			t.Errorf("unreviewed %s/%s inherited %s", entry.pkg, receiver, got.class)
		}
	}
}
