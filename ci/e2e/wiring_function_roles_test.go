// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package e2e

import (
	"strings"
	"testing"
)

// Start with the authority's business operations, including dispatch helpers
// and delegated paths which never appear as HTTP route names.
func (r *functionReview) reviewAuthority(t *testing.T) {
	const authority = "certificates/authority.Authority"
	add := func(class functionClass, reason, methods string) {
		r.add(t, authority, class, reason, methods)
	}
	add(fullAccess, "X.509 signing and ACME finalization",
		`
		Sign SignWithContext SignCompositeWithContext SignKEMWithContext SignSLHWithContext
		SignSLHWithContextClaim signX509 signX509WithIssuer signComposite signCompositeWithPrepared signKEM
		signSLH`)
	add(fullAccess, "holder renewal and rekey",
		`
		Renew Rekey RenewContext RenewCompositeWithToken RekeySLHWithProofV1 RenewSLHWithProofV1
		renewComposite renewContext renewMixedSignature renewSLH renewProofSubject`)
	add(fullAccess, "authorized revocation, CRL and administrative status",
		"Revoke RevokeWithSLHProofV1 RevocationStatus GetCertificateRevocationList revoke revokeWithCRL")
	add(fullAccess, "ACME MTC issuance, lifecycle and revocation",
		"SubmitACMEMTCWithContext CompleteMTCWithContext CheckMTCExistingCertificateForLifecycle RevokeMTC")
	add(fullAccess, "SSH certificate lifecycle, configuration and discovery",
		`
		GetSSHRoots GetSSHFederation GetSSHConfig GetSSHBastion SignSSH RenewSSH RekeySSH SignSSHAddUser
		CheckSSHHost GetSSHHosts signSSH renewSSH rekeySSH revokeSSH`)
	add(fullAccess, "trust bundles and provisioner discovery",
		`
		Root GetRootCertificate GetRootCertificates GetRoots GetFederation GetIntermediateCertificate
		GetIntermediateCertificates GetEncryptedKey GetProvisioners`)
	add(fullAccess, "scoped administrator, provisioner and policy management",
		`
		LoadAdminByID GetAdmins StoreAdmin UpdateAdmin RemoveAdmin LoadProvisionerByID LoadProvisionerByName
		StoreProvisioner UpdateProvisioner RemoveProvisioner GetAuthorityPolicy CreateAuthorityPolicy
		UpdateAuthorityPolicy RemoveAuthorityPolicy`)
	add(fullAccess, "X.509 and SSH proof-bound issuance",
		"SignWithSLHProofV1 AuthorizeSSHSignWithSLHProofV1")
	add(sdkOnly, "client bootstrapping and administrative proof negotiation",
		"Version IssueAdminSLHProofV1Handle")
	add(localOnly, "authority host owns keys, export, recovery and lifecycle",
		`
		Export Shutdown CloseForReload ReloadAdminResources RenewSLHOffline
		GenerateCertificateRevocationList GenerateMTCCRL LoadMTCCosigner LoadMTCCosignerFromKMS
		GetX509Signer GetTLSCertificate`)
	add(internalOnly, "privileged state, not an independent disclosure or write operation",
		`
		GetID GetDatabase GetAdminDatabase GetConfig GetBackdate GetInfo IsAdminAPIEnabled IsRevoked IsCertificateRevoked GetSCEP
		HasACMEProvisioner GetTLSOptions LoadAdminBySubProv LoadProvisionerByCertificate
		LoadProvisionerByToken WithEABProvisioner NewRAProvisioner MatchesLocalCRLScope`)
	add(internalOnly, "authorization, proof verification and one-time grants must stay behind the owning operation",
		`
		AuthorizeAdminToken UseToken Authorize AuthorizeSign AuthorizeRenewToken
		AuthorizeCompositeRenewToken AuthorizeAdminWithSLHProofV1 RedeemAdminSLHProofV1Handle AreSANsAllowed`)
	add(internalOnly, "issuance transaction and storage stages cannot be invoked independently",
		`
		PrepareExternalSign StoreClassicExternalCertificate ConfirmKEMPoPStored RegisterVerifiedStoredMTC
		RegisterVerifiedHistoricalMTC SubmitMTCWithContext PreparePreauthorizedSign
		StoreClassicSQLCertificate ConfirmSLHACMEStored`)
	add(internalOnly, "issuer configuration, limits and provider capability checks",
		`
		CompositeX509Profile MaxCompositeRequestBytes MaxCompositeLifecycleBytes ExternalSigningConfigured
		HasCompositeParent RequiresSeparateServiceTLS KEMPoPRecoveryAvailable SLHProofV1Policy
		ConfigureSLHProofHTTP SLHX509Profile MaxSLHRequestBytes GetSSHCompositeCertificateLimitBytes`)
	const ra = "certificates/ra"
	r.add(t, ra, sdkOnly, "the integrating RA persists its own intent, holds mTLS grants and verifies receipts",
		`
		Observer.Observe Observer.VerifyReceipt Submitter.Submit Fingerprint Scope.Digest Service.ServeHTTP
		Service.handle Service.submit Service.revoke Service.observe`)
	r.add(t, ra, localOnly, "exclusive local initialization and reservation recovery", "Initialize CloseReservation")
	r.add(t, ra, internalOnly, "service construction and request admission", "New Service.Guard")
}

func (r *functionReview) reviewClients(t *testing.T) {
	const ca = "certificates/ca"
	const native = ca + ".Client"
	const admin = ca + ".AdminClient"
	const acme = ca + ".ACMEClient"
	r.add(t, native, sdkOnly, "client identity negotiation, transport ownership and TLS integration",
		`
		GetCaURL GetRootCAs SetTransport CloseIdleConnections Version VersionWithContext RootFingerprint
		RootFingerprintWithContext GetClientTLSConfig GetServerTLSConfig Transport`)
	r.add(t, native, fullAccess, "native CA discovery, issuance, lifecycle and SSH actions",
		`
		Health HealthWithContext Root RootWithContext Sign SignWithContext Renew RenewWithContext
		RenewWithToken RenewWithTokenAndContext Rekey RekeyWithContext Revoke RevokeWithContext Provisioners
		ProvisionersWithContext ProvisionerKey ProvisionerKeyWithContext Roots RootsWithContext Federation
		FederationWithContext SSHSign SSHSignWithContext SSHRenew SSHRenewWithContext SSHRekey
		SSHRekeyWithContext SSHRevoke SSHRevokeWithContext SSHRoots SSHRootsWithContext SSHFederation
		SSHFederationWithContext SSHConfig SSHConfigWithContext SSHCheckHost SSHCheckHostWithContext
		SSHGetHosts SSHGetHostsWithContext SSHBastion SSHBastionWithContext`)
	r.add(t, native, fullAccess, "bounded or proof-specific variants of native certificate and trust operations",
		`
		RenewWithCompositeProof RekeyWithCompositeProof SignCompositeWithLimit SignSLHWithLimit
		CRLWithContext IntermediatesWithContext RootsBundleWithContext FederationBundleWithContext
		RenewWithSLHProofV1 RekeyWithSLHProofV1 SignWithSLHProofV1 RevokeWithSLHProofV1
		SSHSignWithSLHProofV1`)
	r.add(t, admin, sdkOnly, "admin capability negotiation before a management operation", "IsEnabled IsEnabledWithContext")
	r.add(t, admin, fullAccess, "scoped remote management and revocation status",
		`
		GetAdmin GetAdminWithContext GetAdminsPaginate GetAdminsPaginateWithContext GetAdmins
		GetAdminsWithContext CreateAdmin CreateAdminWithContext RemoveAdmin RemoveAdminWithContext
		UpdateAdmin UpdateAdminWithContext GetProvisioner GetProvisionerWithContext GetProvisionersPaginate
		GetProvisionersPaginateWithContext GetProvisioners GetProvisionersWithContext RemoveProvisioner
		RemoveProvisionerWithContext CreateProvisioner CreateProvisionerWithContext UpdateProvisioner
		UpdateProvisionerWithContext GetExternalAccountKeysPaginate
		GetExternalAccountKeysPaginateWithContext CreateExternalAccountKey
		CreateExternalAccountKeyWithContext RemoveExternalAccountKey RemoveExternalAccountKeyWithContext
		CreateProvisionerWebhook CreateProvisionerWebhookWithContext UpdateProvisionerWebhook
		UpdateProvisionerWebhookWithContext DeleteProvisionerWebhook DeleteProvisionerWebhookWithContext
		RevocationStatus`)
	for _, scope := range []string{"Authority", "Provisioner", "ACME"} {
		for _, operation := range []string{"Get", "Create", "Update", "Remove"} {
			action := operation + scope + "Policy"
			r.add(t, admin, fullAccess, "scoped admin policy actions", action+" "+action+"WithContext")
		}
	}
	r.add(t, acme, fullAccess, "ACME account, order discovery, validation, issuance and lifecycle",
		`
		RotateAccountKey RotateAccountKeyWithKey RotateAccountKeyWithKeyContext GetDirectory GetNonce
		GetNonceContext NewOrder NewOrderContext NewTrackedOrderContext GetChallenge GetChallengeContext
		ValidateChallenge ValidateChallengeContext ValidateWithPayload ValidateWithPayloadContext GetAuthz
		GetAuthzContext GetOrder GetOrderContext FinalizeOrder FinalizeOrderContext FinalizePoPOrder
		FinalizePoPOrderContext GetCertificate GetCertificateContext RevokeCertificate GetAccountOrders
		GetAccountOrdersContext GetGenericACMEAccount GetGenericACMEAccountContext UpdateGenericACMEAccount
		UpdateGenericACMEAccountContext DeactivateGenericACMEAccount DeactivateGenericACMEAccountContext
		GetGenericAuthorizationContext DeactivateGenericAuthorizationContext ValidateKEMChallenge
		ValidateKEMChallengeContext RevokeCertificateWithAccountKeyContext GetSLHCertificateChain
		GetSignedCertificateChain GetSignedCertificateChainContext GetRenewalInfo ReadManagedOrderContext`)
	r.add(t, acme, fullAccess, "MTC issue, renew, rekey, retrieve and revoke",
		`
		FetchMTCOrder FetchMTCOrderContext FinalizeMTCOrder FinalizeMTCOrderContext RevokeMTCCertificate
		RevokeMTCCertificateContext FetchMTCBundle FetchMTCBundleContext FinalizeMTCLifecycleOrder
		FinalizeMTCLifecycleOrderContext FinalizeMTCLifecycleOrderWithLifetime
		FinalizeMTCLifecycleOrderWithLifetimeContext`)
	r.add(t, acme, sdkOnly, "caller owns generic ACME transaction state or uses optional third-party directory features",
		`
		AccountURL RecoverExistingACMEAccount RecoverExistingACMEAccountContext
		PreauthorizeGenericDNSContext NewGenericOrderContext NewGenericOrderWithProfileContext
		GetGenericOrderContext FinalizeGenericOrderContext GetGenericChallengeContext
		GetGenericCertificateContext GetGenericCertificateChainContext ActivateGenericChallengeContext
		RegisterGenericACMEAccount RegisterGenericACMEAccountContext ValidateAccountResource`)
	r.add(t, ca+".ACMERevocationClient", sdkOnly, "key-holder flow does not select a saved ACME account", "RevocationEndpoint RevokeCertificateWithCertificateKeyContext")
	r.add(t, ca, fullAccess, "ACME account, saved order and revocation flows",
		`
		NewACMEClient NewACMEClientWithAccountAlgorithm NewACMEClientWithAccountAlgorithmContext
		NewACMEClientWithAccountKey NewACMEClientWithAccountKeyContext OpenACMEClientWithAccountKey
		OpenACMEClientWithAccountKeyContext RevokeACMEWithSavedAccount NewKEMOrderReader
		KEMOrderReader.Observe OpenManagedACMEAccountContext NewRenewalInfoClientContext`)
	r.add(t, ca, localOnly, "operator-owned initialization, offline maintenance, process and store lifecycle",
		`
		InitializeLocalAdministration New CA.Init CA.Run CA.Stop CA.Reload ReconcileClassicExternalACMEOrder
		LoadDefaultIdentity WriteDefaultIdentity CheckKEMStore NewOfflineAuthority RunMTCService
		RunMTCLaboratoryService ReadOfflinePoPStatus InitializeRAOperations CloseRAReservation
		RevocationStatusOffline RegenerateLocalCRL StopHandler StopReloaderHandler
		AuditSLHProcessingIndexOffline AuditOrderV3CompactIndexOffline EnableExclusiveSQLAdmin
		SQLAuthorityTargetDigest InitializeEmptySQLAuthority MTCSQLDomainID MTCLifecycleSQLTargetDigest
		InitializeEmptyMTCLifecycleSQLStore MTCSQLViewTargetDigest InitializeEmptyMTCSQLView`)
	r.add(t, ca, sdkOnly, "embedded client or server construction, local options and credential objects",
		`
		NewGenericACMEClient NewGenericACMEClientWithContext NewGenericACMERevocationClientWithContext
		ValidateKEMOrderURL NewAdminClient WithAdminCursor WithAdminLimit WithAdminSLHProofV1 Bootstrap
		BootstrapClient BootstrapServer BootstrapListener WithConfigFile WithX509CAService WithPassword
		WithSSHHostPassword WithSSHUserPassword WithIssuerPassword WithDatabase WithTLSConfig
		WithLinkedCAToken WithQuiet WithTransport WithTransportDecorator WithInsecure WithRootFile
		WithRootSHA256 WithCABundle WithCertificate WithNoDefaultIdentity WithAdminX5C WithRetryFunc
		WithTimeout WithProvisionerRevision WithProvisionerCursor WithProvisionerLimit WithProvisionerID
		WithProvisionerName NewClient CreateSignRequest CreateCertificateRequest CreateIdentityRequest
		WithKEMStoreInitialization WithLocalStoreInitialization NewProvisioner WithRenewBefore
		WithRenewJitter NewTLSRenewer Certificate IntermediateCertificate RootCertificate TLSCertificate
		RequireAndVerifyClientCert VerifyClientCertIfGiven AddRootCA AddClientCA AddRootsToRootCAs
		AddRootsToClientCAs AddFederationToRootCAs AddFederationToClientCAs AddRootsToCAs AddFederationToCAs
		WithTransportIdentity`)
	r.add(t, ca, fullAccess, "MTC ACME transactions and relative representation",
		`
		mtcIssuerGate.VerifyMTCLifecyclePrevious mtcIssuerGate.CompleteLandmarkRelative
		mtcIssuerGate.BindMTCOrder mtcIssuerGate.SubmitACMEMTCWithContext mtcIssuerGate.RevokeMTC`)
}

func (r *functionReview) reviewResponders(t *testing.T) {
	const api = "certificates/api"
	const acme = "certificates/acme/api"
	const admin = "certificates/authority/admin/api"
	for name := range apiEvidence {
		if name == "Version" {
			r.add(t, api, sdkOnly, nativeActions[name], name)
		} else {
			r.add(t, api, fullAccess, nativeActions[name], name)
		}
	}
	r.add(t, api, internalOnly, "response encoding or protected audit logging",
		"LogCertificate LogSSHCertificate logOtt logRevoke logSSHRevoke writeCompositeSignResponse writeSLHSignResponse")
	r.add(t, api, fullAccess, "proof-specific dispatch on existing sign, renew, rekey, revoke and SSH routes",
		`
		signCompositeIfSelected renewCompositeIfSelected signSLHIfSelected renewSLHIfSelected
		signSLHProofV1IfSelected renewSLHProofV1IfSelected rekeySLHProofV1IfSelected
		cycleSLHProofV1IfSelected revokeSLHProofV1IfSelected sshSignSLHProofV1IfSelected`)
	r.add(t, acme, fullAccess, "ACME account, order, challenge, PoP, certificate and lifecycle routes",
		`
		NewAccount GetOrUpdateAccount GetOrdersByAccountID GetOrDeactivateAuthorization GetNonce
		GetDirectory GetAuthorization GetChallenge GetCertificate GetLandmarkCertificate KeyChange NewOrder
		GetOrder FinalizeOrder GetRenewalInfo RevokeCert finalizePoP`)
	r.add(t, acme, internalOnly, "protocol decoding, logging or unmounted rejection helper",
		"NotImplemented logNonce readJWSBody logOrdersByAccount logRevoke")
	seenAdmin := make(map[string]bool)
	for handler := range adminEvidence() {
		name := handler
		if strings.HasPrefix(handler, "issuerPlans(") {
			name = "issuerPlans"
			if seenAdmin[name] {
				continue
			}
			seenAdmin[name] = true
		}
		if strings.HasPrefix(handler, "issuerChange(") {
			name = "issuerChange"
			if seenAdmin[name] {
				continue
			}
			seenAdmin[name] = true
		}
		switch {
		case strings.HasSuffix(handler, "Policy"):
			name = "policyAdminResponder." + handler
		case strings.HasSuffix(handler, "Webhook"):
			name = "webhookAdminResponder." + handler
		case strings.Contains(handler, "ExternalAccountKey"):
			name = "acmeAdminResponder." + handler
		case handler == "issueSLHProofAdminHandle":
			r.add(t, admin, sdkOnly, adminAction(handler), name)
			continue
		}
		reason := adminAction(handler)
		if name == "issuerPlans" {
			reason = "ca/issuer/plan ca/issuer/show ca/issuer/import ca/issuer/apply"
		}
		if name == "issuerChange" {
			reason = "ca/admin/issuer/validate ca/admin/issuer/activate"
		}
		r.add(t, admin, fullAccess, reason, name)
	}
	r.add(t, admin, fullAccess, "delegated EAB management",
		"acmeAdminResponder.getExternalAccountKeys acmeAdminResponder.createExternalAccountKey acmeAdminResponder.deleteExternalAccountKey")
	r.add(t, "certificates/scep/api", internalOnly, "SCEP device protocol, no independent operator action", "Get Post writeResponse rejectRequest fail")
	r.add(t, "certificates/mtc/truststate", localOnly, "the destination reader validates and advances its own head",
		"GenerationVerifier.SubmitCheckpoint GenerationVerifier.PreviewCheckpoint GenerationVerifier.SubmitCheckpointWithResult GenerationStore.PendingConflict")
	r.add(t, "certificates/mtc/truststate", sdkOnly, "reader verifies signed opinions and never exposes a remote signing operation",
		"GenerationVerifier.CheckDistributionTargets GenerationVerifier.CheckLDPTargets GenerationVerifier.VerifyOlderRelative")
	r.add(t, "certificates/mtc/transport", fullAccess, "MTC distribution for verification of ACME responses",
		"DistributionClient.FetchTrustedSubtree PublicDistributionClient.OpenTrust PublicDistributionClient.FetchTrustedSubtree")
	r.add(t, "certificates/mtc/transport", sdkOnly, "dedicated authenticated service clients own synchronization and fencing",
		`
		GuardClient.LatestFenced GuardClient.LookupFenced MirrorClient.StateFenced
		MirrorClient.LatestSignatureFenced MirrorClient.VerifyCandidateFenced GuardClient.ReserveFenced
		GuardClient.ConfirmFenced GuardClient.LookupFencedEffect MirrorClient.ApplyFenced
		MirrorClient.SignSubtreeFenced MirrorClient.LookupFencedEffect MirrorClient.PromotePublicFenced
		MirrorClient.RestorePublicFenced GuardClient.Reserve GuardClient.Lookup GuardClient.Latest
		GuardClient.Confirm MirrorClient.State MirrorClient.LatestSignature MirrorClient.Apply
		MirrorClient.SignSubtree TrustUpdateClient.Fetch`)
}
