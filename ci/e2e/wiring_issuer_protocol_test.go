// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package e2e

import (
	"go/ast"
	"testing"
)

func (r *functionReview) reviewIssuerProtocolInterfaces(t *testing.T) {
	r.add(t, "certificates/db/conversion", localOnly, "ca issuer conversion seal/inspect/apply uses a separately pinned frozen inventory and approved plan under exclusive local custody; no online conversion or PKI replay",
		"Inspect InspectOrders SourceSeal Convert")
	r.add(t, "certificates/db/conversion", sdkOnly, "bounded cold-archive readers and public references for embedding tools; caller owns local custody and authorization, never an online signing or trust grant",
		"Issuer.Reference OpenLegacySecurity LegacySecurity.Counts LegacySecurity.UsedToken LegacySecurity.UsedRA LegacySecurity.ReservedProof OpenLegacyOrders LegacyOrders.Account LegacyOrders.Order")
	r.add(t, "crypto/jose", sdkOnly, "bounded holder-proof verification; returned chain still requires receipt, trust, revocation and authorization checks by the caller", "VerifyHolderX5C")
	r.add(t, "cli/flags", internalOnly, "native commands parse one canonical issuer UUID; only the CA can authorize its selection", "ParseIssuerGeneration")
	r.add(t, "certificates/internal/racut", internalOnly, "test-only interruption context; production Check is inert and With refuses non-test execution", "With Check")
	r.add(t, "certificates/internal/racut", internalOnly, "isolated test child observation only; no observer or effective marker in production", "Mark ObserveChild")
	r.add(t, "certificates/db/registry", internalOnly, "exclusive pre-open identity inspection, no independent operation", "inspectAndClose inspectJournalCopy")
	r.add(t, "certificates/internal/ratest", internalOnly, "private real-store test directories and an empty negative permission fixture", "Directory EmptySharedDirectory createDirectory")
	r.add(t, "certificates/internal/maintenancetest", internalOnly, "creates real empty local stores for maintenance tests through nosql, not an operator command", "EmptyClassicV3 EmptyClassicV3OnDriver")
	r.add(t, "certificates/commands", localOnly, "server command opens the pinned runtime and retains ownership until shutdown; no remote process-management endpoint", "runIssuerServer")
	r.add(t, "certificates/authority/provisioner", internalOnly, "captures and checks immutable public order constraints inside acceptance and finalization; none of these checks grants signing rights",
		"ACME.CaptureOrderPolicy ParseACMEOrderPolicy ACMEOrderPolicy.CheckSignedCertificate ACMEOrderPolicy.CheckKEMCertificate AllowsSignatureSubjectSelection")
	r.add(t, "certificates/acme", fullAccess, "authenticated FinalizeOrder route and its SDK/CLI finalization consumers dispatch the issuer-bound variant",
		"Order.FinalizeBound Order.finalizeBoundLocal")
	r.add(t, "certificates/acme", fullAccess, "authenticated GetOrder and SDK/CLI order reads observe the original durable result without a new signing attempt", "Order.ReconcileBoundFinalization")
	r.add(t, "certificates/acme", internalOnly, "order-owned guards and observation helpers require exact account, provisioner, assignment and CSR or KEM proof; no independent grant or effect",
		"Order.CheckSingleIssuerFinalization Order.ClassifyFinalization Order.reconcileBoundFinalization Order.reconcileBoundPoP")
	r.add(t, "certificates/acme/api", internalOnly, "NewOrder renders a scoped selection refusal or a pre-insertion revision conflict", "renderOrderSelectionError")
	r.add(t, "certificates/api", internalOnly, "renew/rekey dispatch validates the holder transport and bounded envelope before the existing authority operation", "routeHolder")
	r.add(t, "certificates/authority.Authority", internalOnly, "shared implementation behind authorized native and SLH revocation; public RevokeScoped owns the operational interface", "revokeScoped")
	r.add(t, "certificates/ra.Service", internalOnly, "RA service owns the authorized effect and observation of durable results; no standalone operation or signing replay",
		"revokeRouted reconcileRoutes")
}

func TestIssuerProtocolInventory(t *testing.T) {
	r := reviewedFunctions(t)
	for key, want := range map[string]functionClass{
		"certificates/db/conversion.Convert":                           localOnly,
		"certificates/db/conversion.Inspect":                           localOnly,
		"certificates/db/conversion.LegacySecurity.UsedToken":          sdkOnly,
		"crypto/jose.VerifyHolderX5C":                                  sdkOnly,
		"cli/flags.ParseIssuerGeneration":                              internalOnly,
		"certificates/internal/racut.With":                             internalOnly,
		"certificates/internal/ratest.Directory":                       internalOnly,
		"certificates/internal/maintenancetest.EmptyClassicV3OnDriver": internalOnly,
		"certificates/commands.runIssuerServer":                        localOnly,
		"certificates/acme.Order.FinalizeBound":                        fullAccess,
		"certificates/acme.Order.ReconcileBoundFinalization":           fullAccess,
		"certificates/acme.Order.ClassifyFinalization":                 internalOnly,
		"certificates/api.routeHolder":                                 internalOnly,
		"certificates/authority.Authority.revokeScoped":                internalOnly,
		"certificates/ra.Service.reconcileRoutes":                      internalOnly,
	} {
		got, ok := r.decisions[key]
		if !ok || got.class != want || got.reason == "" {
			t.Errorf("%s: got %v, want %s with rationale", key, got, want)
		}
	}
}

func TestIssuerProtocolInventoryRejectsUnreviewed(t *testing.T) {
	for _, item := range []struct{ pkg, receiver, name string }{
		{"certificates/acme", "Order", "FinalizeAnother"},
		{"certificates/acme", "Order", "reconcileAnother"},
		{"certificates/authority", "Authority", "revokeAnother"},
		{"certificates/ra", "Service", "reconcileAnother"},
	} {
		files, tree := fixtureAST(t, "package candidate\nfunc (s *"+item.receiver+") "+item.name+"() {}")
		fn := tree.Decls[0].(*ast.FuncDecl)
		r := functionReview{groups: map[string]bool{item.pkg: true}}
		if got := r.classify(item.pkg, item.receiver+".", fn, files); got.class != unwired {
			t.Errorf("%s.%s inherited %s", item.pkg, item.name, got.class)
		}
	}
}
