// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package e2e

import "testing"

// These are integration contracts, not a default for methods of a new SDK
// type or a new KMS provider. The method names retain their receiver.
func (r *functionReview) reviewIntegrationObjects(t *testing.T) {
	r.add(t, "certificates/ca", sdkOnly, "SDK provisioner identity and token options belong to the caller",
		`
		Provisioner.Audience Provisioner.Fingerprint Provisioner.Kid Provisioner.Name Provisioner.SSHAudience
		Provisioner.SSHToken Provisioner.SetAudience Provisioner.SetFingerprint Provisioner.SetSSHAudience
		Provisioner.Token ProvisionerOptions.Apply`)
	r.add(t, "certificates/ca", sdkOnly, "typed errors convey status to an embedding client",
		`
		ACMEAuthorizationCreationUncertainError.Error ACMEAuthorizationCreationUncertainError.Unwrap
		ACMEKeyChangeNotSentError.Error ACMEKeyChangeNotSentError.Unwrap
		ACMEMutationOutcomeUncertainError.Error ACMEMutationOutcomeUncertainError.Unwrap
		ACMEOrderCreationUncertainError.Error ACMEOrderCreationUncertainError.Unwrap AdminClientError.Error
		GenericACMEProblemError.Error MTCReadHTTPError.Error MTCReadHTTPError.Unwrap`)
	r.add(t, "certificates/mtc/cosign", sdkOnly, "service-to-service integration requires the guard, cosigner or mirror authority",
		`
		AddInitialNoSQLViewState CheckpointSignClaim EmptyNoSQLViewReady KeyID Message NewSigner
		NoSQLView.CheckpointSignClaim NoSQLView.Close NoSQLView.FencedPublicKeyBytes NoSQLView.FencedSignature
		NoSQLView.LatestSignature NoSQLView.LocalModeReady NoSQLView.RefreshLocalCheckpoint
		NoSQLView.RefreshPublicCheckpoint NoSQLView.SignCheckpoint NoSQLView.SignCheckpointFenced
		NoSQLView.SignDirectCRL NoSQLView.SignDirectCRLFenced NoSQLView.SignSubtree
		NoSQLView.SignSubtreeFenced NoSQLView.State NoSQLViewTable NoteLine NoteText OpenFencedView
		OpenLocalNoSQLView OpenNoSQLView OpenView CheckpointSignerPresent ParseCheckpointNote SignatureDigest Signer.NoteLine
		Signer.Public Signer.PublicName Signer.Sign Verify View.CheckpointSignClaim View.Close
		View.FencedPublicKeyBytes View.FencedSignature View.LatestSignature View.RefreshLocalCheckpoint
		View.SignCheckpoint View.SignCheckpointFenced View.SignDirectCRL View.SignDirectCRLFenced
		View.SignSubtree View.SignSubtreeFenced View.State fencedGuardAdapter.Lookup`)
	r.add(t, "certificates/mtc/guard", sdkOnly, "service-to-service integration requires the guard, cosigner or mirror authority",
		`
		ConfirmDigest Open ReserveDigest Store.Close Store.Confirm Store.ConfirmFenced
		Store.EnableFencedProtocol Store.FencedProtocol Store.Latest Store.Lookup Store.LookupEffect
		Store.Reserve Store.ReserveFenced`)
	r.add(t, "certificates/mtc/mirror", sdkOnly, "service-to-service integration requires the guard, cosigner or mirror authority",
		`
		ApplyDigest Open Replica.AddPackage Replica.Apply Replica.ApplyFenced Replica.CheckpointNote
		Replica.Close Replica.EnableFencedProtocol Replica.EntryBundle Replica.EntryBundleLimited
		Replica.FencedProtocol Replica.HasEntry Replica.Identity Replica.LatestSignature Replica.LookupEffect
		Replica.MirrorIdentity Replica.NoteLine Replica.Pending Replica.PublicCheckpointNote
		Replica.PublicSnapshot Replica.RefreshLocalCheckpoint Replica.RefreshPublicCheckpoint
		Replica.SignSubtree Replica.SignSubtreeFenced Replica.StageCheckpoint Replica.State
		Replica.StorePublicSnapshotFenced Replica.Tile Replica.VerifyPublicCandidate SubtreeDigest`)
	r.add(t, "crypto/kms/apiv1", localOnly, "in-process provider URI, options and registration",
		`
		AlreadyExistsError.Error AlreadyExistsError.Is AttestSignerFromContext LoadKeyManagerNewFunc
		NewAttestSignerContext NotFoundError.Error NotFoundError.Is NotImplementedError.Error
		NotImplementedError.Is Options.GetType Options.Validate ProtectionLevel.String Register
		SignatureAlgorithm.String Type.Validate TypeOf`)
	r.add(t, "crypto/kms/awskms", localOnly, "CA-side key manager provisioning and handle selection",
		`
		KMS.Close KMS.CreateDecrypter KMS.CreateKey KMS.CreateSigner KMS.GetPublicKey New`)
	r.add(t, "crypto/kms/awskms", sdkOnly, "provider-specific credential or key operation requires a direct provider handle",
		`
		Decrypter.Decrypt Decrypter.Public NewDecrypter NewSigner Signer.Public Signer.Sign`)
	r.add(t, "crypto/kms/azurekms", localOnly, "CA-side key manager provisioning and handle selection",
		`
		KeyVault.Close KeyVault.CreateKey KeyVault.CreateSigner KeyVault.GetPublicKey New`)
	r.add(t, "crypto/kms/azurekms", sdkOnly, "provider-specific credential or key operation requires a direct provider handle",
		`
		KeyVault.ValidateName NewSigner Signer.Public Signer.Sign keyType.KeyType lazyClient.Get`)
	r.add(t, "crypto/kms/capi", localOnly, "CA-side key manager provisioning and handle selection",
		`
		CAPIKMS.Close CAPIKMS.CreateKey CAPIKMS.CreateSigner CAPIKMS.GetPublicKey CAPIKMS.LoadCertificate
		CAPIKMS.LoadCertificateChain New`)
	r.add(t, "crypto/kms/capi", sdkOnly, "provider-specific credential or key operation requires a direct provider handle",
		`
		CAPIKMS.CleanupCredentials CAPIKMS.DeleteCertificate CAPIKMS.DeleteKey
		CAPIKMS.FindCertificatesByIssuer CAPIKMS.ImportKey CAPIKMS.SearchCertificates CAPIKMS.StoreCertificate
		CAPIKMS.StoreCertificateChain CAPISigner.Public CAPISigner.Sign`)
	r.add(t, "crypto/kms/cloudkms", localOnly, "CA-side key manager provisioning and handle selection",
		`
		CloudKMS.Close CloudKMS.CreateDecrypter CloudKMS.CreateKey CloudKMS.CreateSigner CloudKMS.GetPublicKey
		New`)
	r.add(t, "crypto/kms/cloudkms", sdkOnly, "provider-specific credential or key operation requires a direct provider handle",
		`
		AttestationAttribute.String CloudKMS.VerifyAttestation Decrypter.Decrypt Decrypter.Public NewCloudKMS
		NewDecrypter NewSigner Parent Signer.Public Signer.Sign Signer.SignatureAlgorithm`)
	r.add(t, "crypto/kms/mackms", localOnly, "CA-side key manager provisioning and handle selection",
		`
		MacKMS.Close MacKMS.CreateKey MacKMS.CreateSigner MacKMS.GetPublicKey MacKMS.LoadCertificate
		MacKMS.LoadCertificateChain New`)
	r.add(t, "crypto/kms/mackms", sdkOnly, "provider-specific credential or key operation requires a direct provider handle",
		`
		ECDH.Curve ECDH.ECDH ECDH.PublicKey MacKMS.DeleteCertificate MacKMS.DeleteKey MacKMS.SearchKeys
		MacKMS.StoreCertificate MacKMS.StoreCertificateChain Signer.Public Signer.Sign`)
	r.add(t, "crypto/kms/pkcs11", localOnly, "CA-side key manager provisioning and handle selection",
		`
		New PKCS11.Close PKCS11.CreateDecrypter PKCS11.CreateKey PKCS11.CreateSigner PKCS11.GetPublicKey
		PKCS11.LoadCertificate`)
	r.add(t, "crypto/kms/pkcs11", sdkOnly, "provider-specific credential or key operation requires a direct provider handle",
		`
		PKCS11.DeleteCertificate PKCS11.DeleteKey PKCS11.StoreCertificate pqSigner.Public pqSigner.Sign
		rsaSigner.Sign`)
	r.add(t, "crypto/kms/platform", localOnly, "CA-side key manager provisioning and handle selection",
		`
		KMS.Close KMS.CreateKey KMS.CreateSigner KMS.GetPublicKey KMS.LoadCertificate KMS.LoadCertificateChain
		New softKMS.CreateKey`)
	r.add(t, "crypto/kms/platform", sdkOnly, "provider-specific credential or key operation requires a direct provider handle",
		`
		KMS.CleanupCredentials KMS.CreateAttestation KMS.DeleteCertificate KMS.DeleteKey
		KMS.SearchCertificates KMS.SearchKeys KMS.StoreCertificate KMS.StoreCertificateChain KMS.Type
		NewWithTPM softKMS.DeleteCertificate softKMS.DeleteKey softKMS.StoreCertificate
		softKMS.StoreCertificateChain`)
	r.add(t, "crypto/kms/softkms", localOnly, "CA-side key manager provisioning and handle selection",
		`
		CompositeReference CompositeReferences New SoftKMS.Close SoftKMS.CreateCompositePair
		SoftKMS.CreateDecrypter SoftKMS.CreateKey SoftKMS.CreateSigner SoftKMS.EnrollCompositePair
		SoftKMS.GetPublicKey SoftKMS.LoadCertificate SoftKMS.LoadCertificateChain SoftKMS.OpenCompositePair
		ValidateCompositeSelection`)
	r.add(t, "crypto/kms/sshagentkms", localOnly, "CA-side key manager provisioning and handle selection",
		`
		New SSHAgentKMS.Close SSHAgentKMS.CreateKey SSHAgentKMS.CreateSigner SSHAgentKMS.GetPublicKey`)
	r.add(t, "crypto/kms/sshagentkms", sdkOnly, "provider-specific credential or key operation requires a direct provider handle",
		`
		NewFromAgent NewWrappedSignerFromSSHSigner WrappedSSHSigner.LastSignature WrappedSSHSigner.Public
		WrappedSSHSigner.Sign`)
	r.add(t, "crypto/kms/tpmkms", localOnly, "CA-side key manager provisioning and handle selection",
		`
		New TPMKMS.Close TPMKMS.CreateKey TPMKMS.CreateSigner TPMKMS.GetPublicKey TPMKMS.LoadCertificate
		TPMKMS.LoadCertificateChain`)
	r.add(t, "crypto/kms/tpmkms", sdkOnly, "provider-specific credential or key operation requires a direct provider handle",
		`
		NewWithTPM ParseOptions ParseTPMOptions PreferredSignatureAlgorithms SetPreferredSignatureAlgorithms
		TPMKMS.CleanupCredentials TPMKMS.CreateAttestation TPMKMS.DeleteCertificate TPMKMS.DeleteKey
		TPMKMS.SearchCertificates TPMKMS.SearchKeys TPMKMS.StoreCertificate TPMKMS.StoreCertificateChain
		WithAttestationCA WithDisableIdentityEarlyRenewal WithIdentityEarlyRenewalPercentage
		WithPermanentIdentifier WithWindowsCertificateStore WithWindowsIntermediateStore
		attestationClient.Attest`)
	r.add(t, "crypto/kms/uri", localOnly, "in-process provider URI, options and registration",
		`
		HasScheme NewFile NewOpaque Parse ParseWithScheme URI.Get URI.GetBigInt URI.GetBool URI.GetEncoded
		URI.GetHexEncoded URI.GetInt URI.Has URI.Pin URI.Read URI.Set URI.String Values`)
	r.add(t, "crypto/kms/uri", localOnly, "CA-side key manager provisioning and handle selection",
		`
		New`)
	r.add(t, "crypto/kms/yubikey", localOnly, "CA-side key manager provisioning and handle selection",
		`
		New YubiKey.Close YubiKey.CreateDecrypter YubiKey.CreateKey YubiKey.CreateSigner YubiKey.GetPublicKey
		YubiKey.LoadCertificate`)
	r.add(t, "crypto/kms/yubikey", sdkOnly, "provider-specific credential or key operation requires a direct provider handle",
		`
		YubiKey.CreateAttestation YubiKey.Serial YubiKey.StoreCertificate syncDecrypter.Decrypt
		syncSigner.Sign`)
}
