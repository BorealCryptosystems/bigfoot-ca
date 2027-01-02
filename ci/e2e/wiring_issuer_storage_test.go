// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package e2e

import (
	"go/ast"
	"testing"
)

func (r *functionReview) reviewIssuerStorage(t *testing.T) {
	const registry = "certificates/db/registry"
	const issuers = "certificates/authority/issuers"
	r.add(t, registry, internalOnly, "configured replica startup and approved revision validation coordinate only through NoSQL; public replica IDs grant no authority",
		"NewSharedGuard Guard.Shared Store.StartReplica Guard.ConfirmReplica")
	r.add(t, issuers, localOnly, "local candidate assembly transfers its provider leases to the catalog before staging; no independent signing or storage authority", "Catalog.OwnResources")
	r.add(t, registry, sdkOnly, "immutable public population values and coverage diagnostics; resolution requires an already authenticated principal and grants no operation",
		"IssuerBinding.EffectivePopulation Assignment.EffectivePopulation Proposal.ResolveBinding RevocationCoverageError.Error RevocationCoverageError.Unwrap")
	r.add(t, registry, internalOnly, "runtime validation and activation own coverage checks; authenticated ACME newOrder owns assignment before insertion",
		"Store.CheckRevocationCoverage Guard.AssignAuthenticatedOrder Guard.AssignAuthenticatedReplacement")
	r.add(t, registry, localOnly, "ca revoke --offline owns the exact local CA-key target and mandate; protocol adapters use Guard.Revoke for issued certificates and cannot acquire local CA power", "Store.RecordRevocation")
	r.add(t, issuers, localOnly, "local source selection, enrollment and signer ownership through ca issuer commands or server startup; no remote key-path or manager injection",
		"Local Software Token PrepareCSR PrepareLiveCSR Open NewCatalog NewRetiredCatalog Handle.Close Catalog.Close Source.BindIssuer Source.CreateCSR Source.CheckPossession")
	r.add(t, issuers, sdkOnly, "embedding adapter metadata and resource management; readiness is not authorization and Retire only closes a handle without changing durable issuer state",
		"Source.Algorithm Source.Format Source.MatchesSelection Source.Reference Catalog.SharesOwner Catalog.Ready Catalog.Retire Catalog.ProviderID Catalog.SignerProfile")
	r.add(t, issuers, internalOnly, "authenticated authority adapters own exact assignments and guards before catalog signing or activation; no independent catalog endpoint",
		"Catalog.IssueNative Catalog.IssueRA Catalog.IssueACME Catalog.IssueACMEKEM Catalog.IssueACMEAttested Catalog.SignCRL Catalog.Activate Catalog.ValidateActivation Catalog.CheckCurrent Catalog.CheckPublisher")
	r.add(t, registry, localOnly, "ca issuer continuity inspect/prepare/check validates an approved public dossier in a stopped registry; no signing, activation or remote grant",
		"Store.PrepareContinuity")
	r.add(t, registry, localOnly, "local initialization, conversion or service startup owns site identity and handles; Resume completes only the owning initialization transaction, not a new PKI attempt",
		"Begin Resume Published Open Store.Close PrepareDatabaseSchema InitializeDatabase ResumeDatabase OpenDatabase")
	r.add(t, registry, localOnly, "local issuer inventory and parent/anchor commands; input custody and explicit approval remain on the operator host",
		"InspectInventoryReport Store.PinAnchor Store.RegisterPath Store.RecordParent")
	r.add(t, registry, sdkOnly, "read-only bounded inventory and index helpers for embedding tools; no independent trust or operation grant",
		"ReadIntent InspectInventory ReadInventoryObservations ParseInventoryRetirementKeys Store.Inventory Store.InventoryReport ByAccount ByProof ByPublication ByPredecessor ByKey Store.Entries")
	r.add(t, registry, sdkOnly, "public value validation, references and diagnostic causes used by owning adapters; not independently executable PKI operations",
		"ReadinessSubject ParentEvidence.Fresh CRLCheckpoint.NextNumber CRLDecision.Digest ValidateRevisionSpec Proposal.Digest Assignment.Valid PolicyDocumentDigest InventoryObservationError.Error InventoryObservationError.Unwrap InventoryLimitError.Error InventoryLimitError.Unwrap")
	r.add(t, registry, internalOnly, "offline conversion owns a fresh target, imports verified history and publishes configuration only after sealing; no online import route",
		"BeginConversion OpenConversion Store.Import Store.SealConversion Store.ImportRevocation Store.ImportList Store.ImportedList Store.ImportEvidence Store.ImportedEvidence Store.ImportRevocationOnly Store.CheckImportedCounts Store.ImportedTotals")
	r.add(t, registry, internalOnly, "issuer configuration, catalog and activation own immutable paths, policies, enrollment and continuity evidence; these are storage stages rather than separate administration endpoints",
		"Store.LoadPath Store.ContinuityTarget Store.RecheckContinuity Store.ContinuitySummary Store.ContinuityPublication Store.InitialCSR Store.EnrollmentCSR Store.EnrollCSR Store.StorePolicyDocument Store.LoadPolicyDocument Store.LoadProposal Store.ReservePlan Store.LookupPlan Store.FinalizePlan Store.ApprovePlan Store.CurrentRevision Store.CheckSignerAccess Store.PrepareRevision Store.ComparePaths Store.CheckRevisionBase Store.AuthorityID Store.Epoch Store.IssuerState Store.IssuedProfile Store.ParentStatus Store.CheckParent")
	r.add(t, registry, internalOnly, "authenticated signing adapters own exact reservation, guard, durable result and delivery; observation never grants a second effect",
		"NewGuard Store.WithProvider Guard.Describe Guard.Revalidate Guard.AssignIssuer Guard.AssignOrder Guard.AssignSuccessor Guard.ReserveServiceRoles Guard.ReserveEnrollmentKey Guard.Observe Guard.Commit Guard.Reject Guard.Deliver Guard.CheckDelivery Guard.SettleRAIssue Guard.SealRARevocation Store.Reserve Store.ByIntent Store.Resolve Store.Receipt Store.Complete Store.Issuance Store.ByLeaf Store.ByFingerprint Store.ClassifyACME")
	r.add(t, registry, internalOnly, "authorized issuer activation and revocation/publication own these guard and store transitions; low-level variants cannot replace the owning adapter's authentication",
		"Guard.ValidateActivation Guard.Activate Guard.CheckCurrent Guard.CheckPublisher Store.RegisterCRLScope Store.CRLStatus Store.CRLForURL Store.RefreshCRLPath Store.Revocation Store.CRLDecisions Guard.SignCRL Guard.ReadbackCRL Guard.ConfirmCRL Guard.DistributionCRL Store.CheckPublicationEvidence Guard.Revoke Store.StoreCRL Store.StagedCRL Store.ConfirmCRL Store.PublishedCRL Store.ReserveCRL")
	r.add(t, registry, internalOnly, "certificate revocation and local CA-key readers own authorization and output; registry checks also run at every protected operation",
		"Store.Compromise Store.KeyStatus Store.CAKeyStatus Store.CheckNonCAKey Store.KeyImpacts")
	r.add(t, "certificates/acme/db/nosql", internalOnly, "authenticated ACME order or startup observer owns transaction and result readback; these methods never start a new signature",
		"DB.CreateBoundOrder DB.CheckOrderMandate DB.GetClassicLocalFinalizationIntent DB.RefreshClassicProcessingV3 DB.RecoverBoundPoPOrder DB.RecoverBoundPoPBatch DB.ReportBoundClassicRecovery DB.BoundFinalizationV3Active")
	r.add(t, "certificates/db", internalOnly, "configured storage owner preserves context and nosql capability checks; returned nosql handle is borrowed for identity checks, never a native connection or remote data API",
		"DB.GetContext DB.GetBoundedContext DB.ListContext DB.ListPageContext DB.UpdateContext DB.NoSQLDB")
}

func TestIssuerStorageInventory(t *testing.T) {
	r := reviewedFunctions(t)
	for key, want := range map[string]functionClass{
		"certificates/db/registry.PrepareDatabaseSchema":   localOnly,
		"certificates/db/registry.InitializeDatabase":      localOnly,
		"certificates/db/registry.ResumeDatabase":          localOnly,
		"certificates/db/registry.OpenDatabase":            localOnly,
		"certificates/authority/issuers.Catalog.Retire":    sdkOnly,
		"certificates/authority/issuers.Catalog.IssueACME": internalOnly,
		"certificates/authority/issuers.PrepareCSR":        localOnly,
		"certificates/db/registry.Store.PrepareContinuity": localOnly,
		"certificates/db/registry.Store.RecordRevocation":  localOnly,
		"certificates/db/registry.Store.RecordParent":      localOnly,
		"certificates/db/registry.Store.InventoryReport":   sdkOnly,
		"certificates/db.DB.NoSQLDB":                       internalOnly,
	} {
		got, ok := r.decisions[key]
		if !ok || got.class != want || got.reason == "" {
			t.Errorf("%s: got %v, want %s with rationale", key, got, want)
		}
	}
}

func TestIssuerStorageInventoryRejectsUnreviewed(t *testing.T) {
	for _, pkg := range []string{"certificates/authority/issuers", "certificates/db/registry"} {
		files, tree := fixtureAST(t, "package candidate\nfunc AnotherOperation() {}")
		fn := tree.Decls[0].(*ast.FuncDecl)
		r := functionReview{groups: map[string]bool{pkg: true}}
		if got := r.classify(pkg, "", fn, files); got.class != unwired {
			t.Errorf("%s inherited %s", pkg, got.class)
		}
	}
}
