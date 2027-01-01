// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package e2e

import "testing"

// Keep operational classifications explicit even when a capability has no
// HTTP route. Private checkpoint peers are SDK integrations, not public CA APIs.
func (r *functionReview) reviewMTCGenerations(t *testing.T) {
	r.add(t, "certificates/ca", internalOnly, "existing checkpoint rotation and stored publication observation, owned by the MTC runtime", "mtcFamilyCheckpoint.rotate restoreMTCSQLPublicSelected")
	r.add(t, "certificates/mtc/transport", internalOnly, "restore an already durable publication without replaying issuance", "PublicDistribution.restoreLocalPublic familyMirrorPublication.restoreFenced")
	r.add(t, "certificates/mtc/transport", internalOnly, "the publication supervisor selects a completed checkpoint without a remote trigger",
		"PublicDistribution.ScheduleLDP PublicDistribution.SelectLDP")
	r.add(t, "certificates/mtc/truststate", localOnly, "a local file submission can add evidence after suspension without opening a verifier", "GenerationStore.RecordFrozenCheckpoint")
	r.add(t, "certificates/mtc/truststate", sdkOnly, "the embedding verifier owns the conflict evidence and must inspect the restricted result",
		"GenerationStore.VerifyConflictRelative")
	r.add(t, "certificates/mtc/truststate", sdkOnly, "the reader keeps observations and their reference time within one retrieval",
		"GenerationVerifier.ObserveLDPTarget GenerationVerifier.DistributionObservation DistributionObservation.ObservedAt DistributionObservation.Check DistributionObservation.Compare")
	r.add(t, "certificates/mtc/truststate", sdkOnly, "the independent local archive authority signs observed statements and the operator checks a stored witness",
		"GenerationStore.IssueArchiveReceipt HeadConflict.PrefixPath")
	r.add(t, "certificates/mtc/ldp", sdkOnly, "a retrieval can inspect authenticated opinions before a complete envelope is usable",
		"Client.FetchObservationV3 ComparisonVotes")
	r.add(t, "crypto/mtc/merkle", localOnly, "the reader derives an authenticated prefix from an exact cut or path",
		"PrefixRoot Partition.PrefixProof")
	r.add(t, "certificates/mtc/truststate", localOnly, "inspect the installed policy and the verifier's captured predecessor locally",
		"ContinuityPolicy.PermitsConflictCertificate TrustGenerationV1.AllowsSource GenerationVerifier.CapturedHead")
	r.add(t, "certificates/mtc/truststate", localOnly, "local trust inspection via mtc-trust-anchors; an embedded TLS caller retains its live verifier, no remote mutation", "GenerationVerifier.Announcement GenerationVerifier.RetainedLandmarks")
	r.add(t, "certificates/ca", localOnly, "operator-owned inventory, continuity and mirror changes; CLI ca inventory and server mtc commands",
		"BuildConfiguredMTCGenerationContinuity BindLegacyMTCIdentity InspectMTCInventory ChangeMTCMirror PrepareMTCMirrorChange ReadPreparedMTCMirrorCheckpoint")
	r.add(t, "certificates/ca", sdkOnly, "embedding host observes its own authority identity and service failure, without opening another store",
		"CA.MTCParticipant CA.MTCServiceError")
	r.add(t, "certificates/acme", internalOnly, "select the exact family issuer under the owning ACME operation", "Order.SelectMTCIssuer")
	r.add(t, "certificates/mtc/issuer", internalOnly, "CRL identity and serial checks belong to revocation", "Issuer.CRLOrigin Issuer.ContainsCRLSerial")
	r.add(t, "certificates/mtc/issuer", fullAccess, "retrieve the stored relative representation through the ACME certificate route and retrieve-mtc CLI", "Issuer.StoredLandmarkRelative")
	r.add(t, "certificates/mtc/effect", internalOnly, "atomic nosql stages owned by the checkpoint protocol, not independent operations",
		"ReadFamilyPublicSnapshotTransaction WriteFamilyPublicSnapshotTransaction BeginFamilyTransaction LookupFamilyTransaction CompleteFamilyTransaction InvalidateFamilyPublicSnapshot")
	r.add(t, "certificates/mtc/cosign", sdkOnly, "configured checkpoint service owns family views and signatures",
		"NoSQLFamilyViewTables InitializeLocalFamilyViews InitializeFamilyViewsPublication OpenLocalFamilyViews OpenFencedFamilyViews NoSQLFamilyViews.Empty NoSQLFamilyViews.CheckBinding NoSQLFamilyViews.Head NoSQLFamilyViews.PrepareGenesis NoSQLFamilyViews.View NoSQLFamilyViews.FencedView")
	r.add(t, "certificates/mtc/guard", sdkOnly, "checkpoint peer host owns the log selector and lifetime",
		"OpenFamily OpenFencedFamily Family.Log Family.Close Family.FencedProtocol")
	r.add(t, "certificates/mtc/mirror", sdkOnly, "authenticated checkpoint peers and read-only publication adapters; no standalone public mutation",
		`OpenFamily OpenFencedFamily Family.Log Family.Close Family.FencedProtocol
   FamilyLog.LookupEffect FamilyLog.ApplyFenced FamilyLog.SignSubtreeFenced FamilyLog.VerifyPublicCandidate
   FamilyLog.PublicSnapshot FamilyLog.RefreshPublicCheckpoint FamilyLog.State FamilyLog.LatestSignature
   FamilyLog.CheckpointNote FamilyLog.Apply FamilyLog.SignSubtree FamilyLog.RefreshLocalCheckpoint
   FamilyReader.PublicPrefix Family.PromotePublic FamilyLog.Publication FamilyPublication.FencedProtocol
   FamilyPublication.PublicCheckpointNote FamilyPublication.HasEntry FamilyPublication.VerifyPublicCandidate
   FamilyPublication.PublicSnapshot FamilyPublication.LookupEffect FamilyPublication.StorePublicSnapshotFenced
   FamilyPublication.CommitPublicPrefix Family.Reader Family.ReaderByOriginHash FamilyReader.Identity
   FamilyReader.MirrorIdentity FamilyReader.State FamilyReader.CheckpointNote FamilyReader.Tile FamilyReader.EntryBundleLimited`)
	r.add(t, "certificates/mtc/mirror", localOnly, "offline operator mirror replacement and inspection, consumed by server mtc commands",
		"ReplaceFamilySigner ReadPreparedFamilyCheckpoint ReadCurrentPreparedFamilyCheckpoint ReadFamilyCheckpoint ReadPreparedCheckpoint ReplaceSigner")
	r.add(t, "certificates/mtc/transport", sdkOnly, "transport lifetime belongs to the embedding caller", "Client.CloseIdleConnections")
	r.add(t, "certificates/mtc/transport", fullAccess, "generation-bound distribution retrieval and bootstrap, consumed by certificate retrieve-mtc and mtc-trust-bootstrap",
		"GenerationDistributionClient.FetchTrustedSubtree GenerationLDPClient.Retrieve GenerationPublicClient.OpenTrust GenerationPublicClient.FetchTrustedSubtree GenerationUpdateClient.Fetch")
	r.add(t, "certificates/mtc/transport", sdkOnly, "explicit policy caller owns the trust pin and validation context", "DistributionClient.FetchTrustedSubtreeWithPolicy")
	r.add(t, "cli/command/ca", localOnly, "local read-only inventory of the configured MTC store", "inventoryMTCAction")

}
