// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package e2e

import (
	"go/ast"
	"testing"
)

// Classify the operational interfaces independently of route discovery. Local
// key loading and process ownership are not remote administration operations.
// These decisions describe exposure; runtime evidence is recorded separately.
func (r *functionReview) reviewIssuerInterfaces(t *testing.T) {
	r.add(t, "certificates/authority", internalOnly, "validate shared signature restrictions on administration reload without exposing a mutation", "Authority.readsSharedProfiles Authority.checkSharedDeclarations")
	r.add(t, "certificates/authority/admin", internalOnly, "base signature restrictions are checked before publication and on every administration reload", "SharedSignatureProfile")
	r.add(t, "certificates/authority/admin/db/nosql", internalOnly, "read capability only, no write or lease authority", "DB.ReadsSharedProfiles")
	r.add(t, "certificates/ca", internalOnly, "append validated data to the empty authority publication, never a runtime writer", "appendSharedSignatureProfiles appendInitialProvisioners")
	r.add(t, "certificates/authority/provisioner/decision", sdkOnly, "owned policy copies and exception inspection used by policy consumers; no new grant or execution endpoint",
		"Policy.Clone Policy.ExceptionGrants")
	r.add(t, "certificates/internal/mandate", internalOnly, "verified provisioner identity is bound after authentication; never accepted from the request's CSR or population field",
		"WithPrincipal")
	const ca = "certificates/ca"
	r.reviewPopulationInterfaces(t)
	const authority = "certificates/authority"
	r.add(t, "certificates/db/registry", internalOnly, "guided same-name preparation, retry, CRL readback and sealed predecessor checks inside the authorized plan flow", "Store.CheckHistoricalScope Store.PreviewContinuity Store.MatchPlanTransfer Store.CheckPlanContinuity Store.MatchContinuity Store.ContinuityDraft")
	r.add(t, ca, internalOnly, "same-name guided plan validation behind the authenticated import and activation operations", "decodeGuidedEvidence guidedEvidence planService.priorSubject planService.importContinuity")
	r.add(t, authority, internalOnly, "target eligibility within plan creation and activation", "IssuerPlanChange.CheckIssuance")
	r.add(t, ca, internalOnly, "validate the exact destination with the authenticated provisioner", "checkPlanTarget")
	r.add(t, ca, internalOnly, "shared startup requirements before opening a store", "canonicalAuthorityID validateLocalID validateServiceRequirements")
	r.add(t, ca, localOnly, "offline service validation through config check", "CheckServiceConfiguration")
	r.add(t, ca, localOnly, "local operator socket for signer and anchor declarations", "DeclareIssuerLocal")
	r.add(t, authority+"/config", localOnly, "compose a local catalog with approved aliases", "IssuerPlan.WithSelection")
	r.add(t, authority+".IssuerAdministration", internalOnly, "staging, projection and publication owned by the authenticated plan handler", "AttachIssuerPlans ProjectPlan ApplyIssuerPlan")
	r.add(t, authority+".Authority", fullAccess, "authenticated plan operations via issuer CLI, SDK and HTTP", "ManageIssuerPlan")
	r.add(t, ca+".AdminClient", fullAccess, "ca issuer plan, show, import and apply use the authenticated issuer plan API", "CreateIssuerPlanWithContext GetIssuerPlanWithContext ImportIssuerPlanWithContext ApplyIssuerPlanWithContext")
	r.add(t, "certificates/db/registry", internalOnly, "plan projection and validation inside the registry transaction boundary", "ValidDistributionPoint Store.PlanObligations Store.PlanPolicy Store.PlanScope Store.FinalizePlanDocument Store.NeedsPlanPublication Store.CommittedSuccessor Guard.WithdrawPlanConfirmation")
	r.add(t, authority+"/issuers", internalOnly, "local signer identity verification before declaration", "Source.CheckPublicIdentity")
	r.add(t, ca+".issuerWitness", internalOnly, "publish a local public revision after verifying the receipt; no network operation", "publishReference")
	r.add(t, ca+".LocalIssuerService", internalOnly, "restore local selection from authenticated committed plans before serving", "recoverSelection")
	r.add(t, ca+".LocalIssuerService", localOnly, "trusted local operator borrows the live registry and provider leases; no remote paths or new authorization; validation and activation retain their authenticated routes",
		"PrepareNextIssuerRevision PublishNextIssuerCRL StageIssuerRevision WithdrawIssuerRevision CreateIssuerCSR EnrollmentCSR PinAnchor RegisterPath RecordParent RegisterCRLScope InspectIssuerContinuity PrepareIssuerContinuity CheckIssuerContinuity")
	r.add(t, authority+"/admin", sdkOnly, "preserves the existing error cause for SDK and CLI diagnostics without an independent operation", "Error.Unwrap")
	r.add(t, authority+"/admin/db/nosql", internalOnly, "authorized provisioner update binds the exact current and next rows before the owning store transaction", "DB.PrepareEnrollmentUpdate DB.PrepareProfileUpdate")
	r.add(t, authority+"/admin/db/nosql", internalOnly, "local administration bootstrap owns and commits the complete initialization transaction", "AddInitialAdministration")
	r.add(t, authority+"/config", localOnly, "local configuration validation, first/next preparation and server startup; never accepts signer files through HTTP",
		"ParseIssuerPlan Config.HasIssuerPlan Config.ConfiguredIssuerPlan IssuerPlan.Prepare IssuerPlan.PrepareRevision")
	r.add(t, authority+"/config", sdkOnly, "independent copy of a parsed public issuer selection; no activation or signing", "IssuerPlan.Spec")
	r.add(t, authority+"/provisioner/decision", internalOnly, "pure policy and public-key checks used inside authenticated issuance and revocation guards; not an authorization endpoint",
		"Evaluate EvaluateBoth CompareSubjectKeys ExtendedUsages ParseSigningKey ParseSingleSigner Algorithm.ValidSigner Policy.ValidRow Policy.RestrictSigning Result.Allowed")
	r.add(t, "certificates/internal/mandate", internalOnly, "private context binds an already authenticated protocol request, provisioner and CSR for the signing adapter",
		"Bind Lookup AfterChallenge BindSCEP")
	r.add(t, "certificates/db/registry", localOnly, "stopped local store backup through ca issuer backup; no remote archive export", "FreezeBackup")
	r.add(t, "certificates/db/registry", sdkOnly, "canonical local configuration decoding and public inventory integrity reference; not independent PKI effects",
		"ReadInventoryConfiguration FrozenInventory.Digest")
	r.add(t, "certificates/db/registry", localOnly, "one offline installation through ca issuer restore, independently pinned inventory and new private destination; no remote restore", "RestoreBackup")
	r.add(t, ca, localOnly, "operator-controlled files and stopped writers; ca issuer commands and server startup",
		`
		InitializeIssuerRegistry InspectIssuerConversion ConvertIssuerRegistry InspectIssuerContinuity PrepareIssuerContinuity CheckIssuerContinuity CreateIssuerCSR PrepareInitialIssuerRevision PublishInitialIssuerCRL
		ActivateInitialIssuerRevision ConfirmInitialIssuerReplica PrepareNextIssuerRevision PublishNextIssuerCRL LoadIssuerService LoadIssuerServiceForRestore
		ReopenIssuerService RefreshIssuerCRLs LocalIssuerService.Service LocalIssuerService.Close`)
	r.add(t, ca, sdkOnly, "embedding process constructs and owns the service; no remote pointer or provider injection",
		"NewIssuerService WithIssuerService IssuerService.Runtime TLSRenewer.ServiceChainVersion")
	r.add(t, ca, internalOnly, "public-input validation and provider identity canonicalization, not independent operations",
		"IssuerTokenInstance IssuerRevisionRequest.Validate ValidateCRLPublicationURL")
	r.add(t, ca+".AdminClient", fullAccess, "authenticated issuer administration routes and ca admin issuer/keys/issuance commands",
		`
		GetIssuerRevisionWithContext ValidateIssuerRevisionWithContext ActivateIssuerRevisionWithContext
		GetKeyImpactsWithContext GetIssuanceStatusWithContext`)
	r.add(t, ca+".Client", fullAccess, "exact CRL distribution URL readback through crl inspect and ca revoke",
		"CheckCRLPublicationWithContext")
	r.add(t, ca, sdkOnly, "typed error diagnostics consumed by HTTP and CLI renderers; no independent effect",
		`
		IssuanceError.Error IssuanceError.Message IssuanceError.StatusCode IssuanceError.Unwrap
		IssuerAdminError.Error IssuerAdminError.Message IssuerAdminError.StatusCode IssuerAdminError.Unwrap
		IssuerAdminError.OperationExitStatus IssuerActivationCleanupError.Error
		IssuerActivationCleanupError.Message IssuerActivationCleanupError.Unwrap
		IssuerActivationCleanupError.OperationExitStatus IssuerAdminOutcomeUnknownError.Error
		IssuerAdminOutcomeUnknownError.Message IssuerAdminOutcomeUnknownError.Unwrap
		IssuerAdminOutcomeUnknownError.OperationExitStatus`)
	r.add(t, authority+".Authority", fullAccess, "native sign, renew, rekey and revoke dispatch with exact issuer and issuance references",
		"SignRouted SignWithSLHProofV1Result RenewRoutedPeer RenewRoutedToken RenewRoutedSLH RevokeRoutedSLH RevokeScoped")
	r.add(t, authority+".Authority", fullAccess, "authenticated issuer administration read and validation handlers",
		"CurrentIssuerRevision PreviewIssuerRevision")
	r.add(t, authority+".Authority", internalOnly, "service selection and protected owners used by the authenticated operation",
		"UsesIssuerRuntime ScopedLists IssuerAdministration")
	r.add(t, authority+".Authority", internalOnly, "ACME account/order authorization owns assignment, signing and result recording",
		"AssignACMEOrder AssignAuthenticatedACMEOrder AssignAuthenticatedACMEReplacement PrepareACMEIssuer ObserveACMEResult InspectACMEResult ObserveACMEKEMResult ConfirmACMEKEMStored")
	r.add(t, authority+".Authority", internalOnly, "RA service authenticates and binds the operation before using its issuer transaction",
		"PrepareRAIssuer ReadRAResult RevokeRA ReadRARevocation PublishRAList CurrentRAList SettleRAIssue SettleRARevocation")
	r.add(t, authority, internalOnly, "authorized ACME or RA transaction stage; never an independent signing endpoint",
		`
		PreparedACMEIssuer.Sign PreparedACMEIssuer.SignKEM PreparedACMEIssuer.CertificateData
		PreparedACMEIssuer.IssuerFingerprint PreparedPreauthorizedSign.BindRA
		ACMEOrderBinding.RequestDigest ACMEKEMResultFromContext ObservedACMEResult.Chain
		ObservedACMEResult.ResultTime ObservedACMEResult.KEMResultTime IssuerPolicies.Digest`)
	r.add(t, authority, sdkOnly, "embedding process supplies the registry, catalog and distribution binding",
		"NewIssuerRuntime WithIssuerRuntime NewScopedLists WithScopedLists")
	r.add(t, authority+".IssuerAdministration", fullAccess, "authenticated issuer activation, subject incident and object status routes",
		"Activate Impact Status")
	r.add(t, authority+".IssuerAdministration", localOnly, "startup loads the exact prepared catalog and shutdown releases it",
		"Stage Withdraw")
	r.add(t, authority+".IssuerRuntime", internalOnly, "request dispatch observes a shared committed decision and adopts only an independently prepared local catalog", "Synchronize Adopt")
	r.add(t, authority+".IssuerAdministration", internalOnly, "local runtime convergence consumes an already approved staged catalog without another activation", "AdoptCommitted")
	r.add(t, authority+".IssuerRuntime", localOnly, "local startup/bootstrap and authenticated administration own runtime transitions",
		"EnableAdministration CheckConfiguration Activate Validate Prepublish Reopen Close Current")
	r.add(t, authority+".IssuerRuntime", localOnly, "explicit ca issuer refresh-crls verifies the pinned revision; no automatic startup repair or replay of an unknown signature", "Repair")
	r.add(t, authority+".ScopedLists", fullAccess, "registered CRL distribution handler and its SDK/CLI readers", "Distribution")
	r.add(t, authority+".ScopedLists", internalOnly, "authorized revocation, explicit local publication or scheduled CRL refresh owns signing",
		"Publish Refresh")
	r.add(t, "certificates/api", localOnly, "server binds bounded readback to its own distribution handler without a network connection",
		"LocalCRLReader")
	r.add(t, "certificates/api", fullAccess, "native HTTP dispatch and registered CRL distribution; existing client and CLI flows",
		"signRouted successorRouted revokeScoped serveList")
	r.add(t, "certificates/api", internalOnly, "validated result encoding is part of its owning HTTP operation",
		"writeRoutedError writeRoutedResponse writeScopedRevocation writeSLHSignResponseWithReference")
	r.add(t, "certificates/authority/admin/api", internalOnly, "shared authorized handler dispatch and bounded failure encoding",
		"issuerHandler issuerFailure")
}

func TestIssuerInventoryRejectsUnreviewedOperation(t *testing.T) {
	for _, receiver := range []string{"IssuerRuntime", "IssuerAdministration", "ScopedLists"} {
		files, tree := fixtureAST(t, "package authority\nfunc (x *"+receiver+") NewOperation() {}")
		fn := tree.Decls[0].(*ast.FuncDecl)
		r := functionReview{groups: map[string]bool{"certificates/authority": true}}
		if got := r.classify("certificates/authority", receiver+".", fn, files); got.class != unwired {
			t.Errorf("unreviewed %s operation inherited %s", receiver, got.class)
		}
	}
}

func TestIssuerInventoryDistinguishesLocalAndRemote(t *testing.T) {
	r := reviewedFunctions(t)
	for key, want := range map[string]functionClass{
		"certificates/ca.LocalIssuerService.PrepareNextIssuerRevision":  localOnly,
		"certificates/ca.LocalIssuerService.PublishNextIssuerCRL":       localOnly,
		"certificates/ca.LocalIssuerService.StageIssuerRevision":        localOnly,
		"certificates/ca.LocalIssuerService.WithdrawIssuerRevision":     localOnly,
		"certificates/ca.LocalIssuerService.CreateIssuerCSR":            localOnly,
		"certificates/ca.LocalIssuerService.EnrollmentCSR":              localOnly,
		"certificates/ca.LocalIssuerService.PinAnchor":                  localOnly,
		"certificates/ca.LocalIssuerService.RegisterPath":               localOnly,
		"certificates/ca.LocalIssuerService.RecordParent":               localOnly,
		"certificates/ca.LocalIssuerService.RegisterCRLScope":           localOnly,
		"certificates/ca.LocalIssuerService.InspectIssuerContinuity":    localOnly,
		"certificates/ca.LocalIssuerService.PrepareIssuerContinuity":    localOnly,
		"certificates/ca.LocalIssuerService.CheckIssuerContinuity":      localOnly,
		"certificates/db/registry.FreezeBackup":                         localOnly,
		"certificates/db/registry.FrozenInventory.Digest":               sdkOnly,
		"certificates/db/registry.RestoreBackup":                        localOnly,
		"certificates/ca.PrepareNextIssuerRevision":                     localOnly,
		"certificates/ca.LoadIssuerService":                             localOnly,
		"certificates/ca.RefreshIssuerCRLs":                             localOnly,
		"certificates/ca.AdminClient.ActivateIssuerRevisionWithContext": fullAccess,
		"certificates/ca.WithIssuerService":                             sdkOnly,
		"certificates/authority.IssuerAdministration.Stage":             localOnly,
		"certificates/authority.IssuerAdministration.Activate":          fullAccess,
		"certificates/authority.Authority.ReadRAResult":                 internalOnly,
		"certificates/authority.IssuerRuntime.Repair":                   localOnly,
	} {
		got, ok := r.decisions[key]
		if !ok || got.class != want || got.reason == "" {
			t.Errorf("%s: got %v, want %s with rationale", key, got, want)
		}
	}
}
