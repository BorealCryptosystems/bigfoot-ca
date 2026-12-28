// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package e2e

import (
	"go/ast"
	"strings"
	"testing"
)

// Non-controller integration boundaries. Public protocol operations may be
// consumed by a device, mirror or custom client rather than by bigfoot CLI.
// A provider operation is reached via the CA only where policy permits. This
// inventory does not assert the availability of a particular provider.
func (r *functionReview) reviewServices(t *testing.T) {
	const ca = "certificates/ca"
	const acme = "certificates/acme"
	const mtc = "certificates/mtc/"
	r.add(t, ca, localOnly, "process-owned service lifecycle and offline index auditing",
		`
		CA.runCompactJob CA.runOrderV3CleanupJob CA.startOrderV3Cleanup CA.stopOrderV3Cleanup CA.stop
		CA.stopClassicSQLFinalizer CA.reconcileSLHResultsPage auditSQLV3Index auditV3IndexOffline runCompact
		initializeEmptyLocalMTCAuthority mtcLabService.run mtcServices.run mtcServices.stop popServices.stop
		popServices.stopWithin startPoPServices startPoPServicesWithRecovery`)
	r.add(t, ca, internalOnly, "SQL-backed MTC publication proceeds only under the service fence",
		"promoteMTCSQLPublic promoteMTCSQLPublicLocked restoreMTCSQLPublic")
	r.add(t, ca, fullAccess, "MTC publication and native signed request dispatch",
		"serveMTCPublicCRL Client.signWithLimit Client.sendSLHProofV1")
	r.add(t, ca, sdkOnly, "renewing TLS connections in an embedding application",
		`
		TLSRenewer.renewCertificate TLSRenewer.Run TLSRenewer.RunContext TLSRenewer.Stop
		TLSRenewer.StopAndWait TLSRenewer.GetCertificate TLSRenewer.GetCertificateForCA
		TLSRenewer.GetClientCertificate TLSRenewer.PauseAndWait TLSRenewer.Resume TLSRenewer.ValidAt`)
	r.add(t, "certificates/server", localOnly, "server process owns listeners and reload sequencing",
		`
		New Server.Serve Server.ServeReady Server.Shutdown Server.ListenAndServe Server.Reload
		Server.PrepareReload Server.CommitReload Server.ConfigureListenerTLS Server.ValidateRequiredTLS
		Server.Forbidden`)
	r.add(t, "certificates/internal/poprepair", localOnly, "offline operator with closed stores and controlled backup destination",
		"Start Session.Diagnose Session.Apply RecoveryDigest CopyOpenedPair CopyStableDatabase")
	r.add(t, acme+"/db/nosql", localOnly, "maintenance requires exclusive database access via the dedicated tool",
		"DB.AuditOrderV3CompactIndex DB.AuditSLHProcessingIndex DB.ReconcileClassicExternalOrder DB.RepairOfflinePoP")
	r.add(t, acme+"/db/nosql", internalOnly, "transaction recovery is owned by the authorized finalizer",
		"DB.ReconcilePoP DB.RecoverIssuedMTCOrder DB.RecoverSignedPoPBatch")
	r.add(t, acme, fullAccess, "signed order, authorization and finalization variants",
		`
		Order.Finalize Order.FinalizeComposite Order.FinalizeMTC Order.FinalizeMTCLifecycle
		Order.FinalizePoP Order.FinalizeSLH Order.finalize Order.finalizeClassicExternalV3
		Order.finalizeClassicLocalV3 Order.finalizeClassicSQLV3 Order.finalizeSLHPrepared Challenge.Validate`)
	r.add(t, acme, internalOnly, "order completion and recovery use previously authorized state",
		`
		Authorization.UpdateStatus Order.UpdateStatus Order.MatchesMTCIssuance MTCCompletionService.Run
		MTCCompletionService.Step MTCCompletionService.reconcile MTCCompletionService.reconcileHistorical
		MTCCompletionService.reconcileInvalid`)
	r.add(t, acme, localOnly, "offline external issuer reconciliation", "InspectClassicExternalResult")
	r.add(t, "certificates/authority/admin/api", internalOnly, "administrative proof guard before the authorized mutation", "authorizeSLHProofAdminRequest")
	r.add(t, "certificates/ra", internalOnly, "reserved operation owns exactly one serial and publication",
		"Service.submitWithSerial Service.publish journal.audit journal.issuedEvidence")
	r.add(t, "certificates/cas/softcas", fullAccess, "authority-mediated certificate lifecycle and CRLs",
		`
		SoftCAS.CreateCertificate SoftCAS.CreateCompositeCertificate SoftCAS.CreateKEMCertificate
		SoftCAS.CreateSLHCertificate SoftCAS.RenewCertificate SoftCAS.RenewCompositeCertificate
		SoftCAS.RenewSLHCertificate SoftCAS.RevokeCertificate SoftCAS.CreateCRL SoftCAS.CreateCompositeCRL
		SoftCAS.CreateSLHCRL SoftCAS.renewMixed SoftCAS.renewSLHSubjectWithClassicIssuer
		SoftCAS.signClassicReplacementWithClassicIssuer SoftCAS.signCompositeCertificate
		SoftCAS.signSLHCertificate SoftCAS.signSLHSubjectWithClassicIssuer`)
	r.add(t, "certificates/cas/softcas", localOnly, "issuer initialization and signer ownership stay on the CA host",
		"New SoftCAS.GetSigner SoftCAS.CreateCertificateAuthority SoftCAS.createKey SoftCAS.createSigner SoftCAS.initializeKeyManager")
	r.add(t, "certificates/cas/softcas", internalOnly, "provider description and prepared issuer restricted to an authorized transaction",
		`
		SoftCAS.Type SoftCAS.KEMIssuerChain SoftCAS.PreparePreauthorizedIssuer
		preparedPreauthorizedIssuer.CreateCertificate preparedPreauthorizedIssuer.CreateCompositeCertificate
		preparedPreauthorizedIssuer.IssuerFingerprint`)
	for component, receiver := range map[string]string{"stepcas": "StepCAS", "vaultcas": "VaultCAS", "cloudcas": "CloudCAS"} {
		pkg := "certificates/cas/" + component + "." + receiver
		r.add(t, pkg, sdkOnly, "CAS adapter contract delegates to the selected backend and its own credentials",
			"CreateCertificate RenewCertificate RevokeCertificate GetCertificateAuthority Type")
	}
	r.add(t, "certificates/cas/cloudcas", sdkOnly, "provider-specific CA provisioning through the configured Cloud CAS integration", "CloudCAS.CreateCertificateAuthority")
	r.add(t, mtc+"issuer", fullAccess, "MTC order completion, proof retrieval and CRL generation",
		`
		Issuer.Complete Issuer.CompleteLandmarkRelative Issuer.CreateDirectCRL Issuer.Submit
		Issuer.SubmitContext Issuer.complete Issuer.submitFenced`)
	r.add(t, mtc+"issuer", internalOnly, "issuer-owned issuance state and binding to the original ACME order",
		`
		Issuer.ACMECertificateChain Issuer.ACMEOrderByRequestID Issuer.ACMEOrderSubmitted
		Issuer.ACMEOrdersAfter Issuer.AllocateLandmark Issuer.AllocateLandmarkFenced Issuer.BindACMEOrder
		Issuer.CAID Issuer.CRLBounds Issuer.ContainsCompletedSerial Issuer.ForgetACMEOrder
		Issuer.LandmarkNumberForRequest Issuer.LogNumber Issuer.MatchesCompletedCertificate
		Issuer.MatchesCompletedRelative Issuer.MaxCSRBytes Issuer.Origin Issuer.StoredACMECertificate
		Issuer.ValidateCRLIssuer Issuer.VerifiedHistoricalACMECertificate
		Issuer.VerifiedStoredACMECertificate Issuer.WithFencedWorker`)
	r.add(t, mtc+"ldp", sdkOnly, "relying party selects a retrieval policy and transport", "Client.Retrieve NewClient")
	r.add(t, mtc+"transport", sdkOnly, "mirror publication is restricted to the configured service identity",
		`
		MirrorClient.refreshSignature MirrorClient.restorePublicFenced PublicDistribution.Promote
		PublicDistribution.PromoteFenced PublicDistribution.RefreshFenced PublicDistribution.RestoreFenced
		PublicDistribution.promoteLocal PublicMirrorDistribution.Promote
		PublicMirrorDistribution.PromoteFenced PublicMirrorDistribution.RestoreFenced
		PublicMirrorDistribution.restoreFenced`)
	r.add(t, mtc+"transport", internalOnly, "immutable snapshot checks before publishing a refreshed checkpoint", "restoreBase")
	r.add(t, mtc+"transport", internalOnly, "authenticated C2SP exchange between log and monitor",
		"handleAddCheckpoint handleAddEntries handleSignSubtree")
	r.add(t, mtc+"certificate", localOnly, "local proof verification or TLS peer verification",
		`
		VerifyLandmarkRelative VerifyLandmarkRelativeForLifecycle VerifyLandmarkRelativeWithPolicy
		VerifyStandalone VerifyStandaloneForLifecycle VerifyStandaloneForLifecycleWithPolicy
		VerifyTLSLandmarkRelativePeer VerifyTLSStandalonePeer`)
	r.add(t, mtc+"truststate", localOnly, "operator-controlled pinned state and independent rollback anchor",
		`
		Open OpenOwnedWithDatabases OpenWithDatabases Store.Bootstrap Store.ApplyAuthenticated
		Store.AdvanceCheckpoint Store.AdvancePublicCRL`)
	r.add(t, mtc+"runtime", localOnly, "service initialization and store ownership", "Open OpenFencedStores OpenLocalStores")
	r.add(t, mtc+"worker", localOnly, "issuer service owns checkpoint progression and recovery",
		"Worker.Run Worker.Step Worker.StepFenced Worker.ReconcileFenced Worker.WithFencedPublication")
	r.add(t, mtc+"landmark", localOnly, "issuer service advances landmarks", "Manager.Run Manager.Step")
	r.add(t, mtc+"demohttps", localOnly, "operator starts or stops a demonstration listener", "NewStandalone NewBoth Server.Serve Server.Shutdown")
	r.add(t, "certificates/pki", fullAccess, "provisioner discovery and encrypted key retrieval",
		"GetProvisioners GetProvisionersContext GetProvisionerKey GetProvisionerKeyContext")
}

// Every new method on one of these service boundaries is reviewed, even if
// the method has no callers. Private operational dispatch is checked too.
func serviceBoundary(pkg, receiver, name string) bool {
	if ast.IsExported(name) {
		switch pkg {
		case "crypto/identity", "crypto/nssdb", "certificates/mtc/effect":
			return true
		case "certificates/authority/issuers", "certificates/db/registry":
			return true
		case "crypto/composite":
			return receiver == "RoutedLeaf."
		case "certificates/authority/config":
			return receiver == "IssuerPlan."
		case "certificates/authority/provisioner/decision", "certificates/internal/mandate":
			return true
		case "certificates/db/conversion":
			return true
		case "certificates/authority":
			return receiver == "IssuerRuntime." || receiver == "IssuerAdministration." || receiver == "ScopedLists."
		case "certificates/mtc/issuer":
			return receiver == "Issuer."
		case "certificates/acme":
			return receiver == "MTCCompletionService." || receiver == "Order." && name != "ToLog"
		case "certificates/server":
			return receiver == "Server."
		case "certificates/cas/softcas":
			return receiver == "SoftCAS."
		case "certificates/cas/vaultcas", "certificates/cas/stepcas", "certificates/cas/cloudcas":
			return strings.HasSuffix(receiver, "CAS.")
		case "certificates/internal/poprepair":
			return true
		case "certificates/mtc/transport":
			return strings.HasSuffix(receiver, "Client.")
		case "certificates/mtc/worker":
			return receiver == "Worker."
		case "certificates/mtc/landmark":
			return receiver == "Manager."
		}
	}
	switch pkg {
	case "certificates/acme", "certificates/ca", "certificates/ra", "certificates/mtc/transport", "certificates/mtc/issuer", "certificates/authority", "certificates/cas/softcas":
		for _, prefix := range []string{"reconcile", "repair", "recover", "restore", "submit", "finalize", "rotate", "publish", "rekey", "revoke", "deploy", "export"} {
			if name == prefix || strings.HasPrefix(name, prefix) && len(name) > len(prefix) && ast.IsExported(name[len(prefix):]) {
				return true
			}
		}
	}
	return false
}
