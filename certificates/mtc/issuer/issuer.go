// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package issuer completes standalone MTC issuance from an already authorized
// CA request. Authorization and profile policy remain owned by the authority.
package issuer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"errors"
	"math/big"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ldp"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/worker"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

var ErrPending = errors.New("mtc issuer: checkpoint not yet published")
var ErrInvalid = errors.New("mtc issuer: invalid authorized request or state")

// Mirror is the already-authenticated mirror service. The network adapter
// must pin its destination, trust roots, and mTLS client identity.
type Mirror interface {
	LatestSignature(context.Context) (checkpoint.State, cosign.Signature, bool, error)
	SignSubtree(context.Context, checkpoint.State, cosign.Signature,
		uint64, uint64, merkle.Hash, []merkle.Hash) (cosign.Signature, error)
}

type Issuer struct {
	journal          Log
	view             SigningView
	mirror           Mirror
	trust            certificate.Trust
	effects          effect.Claimer
	coordinator      *worker.Worker
	completionClaims func(context.Context, [32]byte) (CompletionEffectClaimer, error)
	ldpExtension     *pkix.Extension
	authorityKeyID   []byte
	admission        *localAppendAdmission
}

// WithFencedWorker binds a SQL issuer to its runtime's checkpoint worker.
// The original low-level issuer is unchanged. This process-local coordination
// does not replace any durable effect claim or SQL ownership check.
func (issuer *Issuer) WithFencedWorker(owner *worker.Worker) (*Issuer, error) {
	if issuer == nil || issuer.effects == nil || owner == nil || issuer.coordinator != nil {
		return nil, ErrInvalid
	}
	bound := *issuer
	bound.coordinator = owner
	return &bound, nil
}

// Origin identifies the exact CA log to which an authority binds requests.
func (issuer *Issuer) Origin() string {
	if issuer == nil {
		return ""
	}
	state, err := issuer.journal.State()
	if err != nil {
		return ""
	}
	return state.Origin
}

// MaxCSRBytes is the configured input bound for an already parsed CSR.
func (issuer *Issuer) MaxCSRBytes() int {
	if issuer == nil {
		return 0
	}
	return issuer.trust.Limits.MaxCSRBytes
}

// CAID returns the exact configured trust anchor identifier. Callers may use
// it to describe an issued path, never as a substitute for validation.
func (issuer *Issuer) CAID() []byte {
	if issuer == nil {
		return nil
	}
	return bytes.Clone(issuer.trust.CAID)
}

func (issuer *Issuer) LogNumber() uint16 {
	if issuer == nil {
		return 0
	}
	return issuer.trust.LogNumber
}

// BindACMEOrder makes an authorized ACME reservation discoverable by the
// supervised completion loop before its entry is appended to the journal.
func (issuer *Issuer) BindACMEOrder(ref ledger.ACMEOrderRef, maxOutstanding int) error {
	if issuer == nil || ref.Origin != "" && ref.Origin != issuer.Origin() {
		return ErrInvalid
	}
	return issuer.journal.BindACMEOrder(ref, maxOutstanding)
}

// ACMEOrdersAfter pages over durable ACME bindings without loading all orders.
func (issuer *Issuer) ACMEOrdersAfter(after [32]byte, limit int) ([]ledger.ACMEOrderRef, error) {
	if issuer == nil {
		return nil, ErrInvalid
	}
	return issuer.journal.ACMEOrdersAfter(after, limit)
}

// ACMEOrderByRequestID locates one durable binding. The ACME database must
// still verify its account, order and authorization state before a new claim.
func (issuer *Issuer) ACMEOrderByRequestID(requestID [32]byte) (
	ledger.ACMEOrderRef, bool, error,
) {
	if issuer == nil {
		return ledger.ACMEOrderRef{}, false, ErrInvalid
	}
	return issuer.journal.ACMEOrderByRequestID(requestID)
}

// ACMEOrderSubmitted reports whether the exact authorized entry and payload
// were committed. A processing reservation without append stays in
// reconciliation; it does not authorize a second submission.
func (issuer *Issuer) ACMEOrderSubmitted(requestID [32]byte) (bool, error) {
	if issuer == nil {
		return false, ErrInvalid
	}
	return issuer.journal.ACMEOrderSubmitted(requestID)
}

// StoredACMECertificate returns the exact DER previously completed for a
// terminal ACME order. It is for reconciliation only; it does not validate
// current time or revocation and must not be used to authorize a new action.
func (issuer *Issuer) StoredACMECertificate(requestID [32]byte) ([]byte, bool, error) {
	if issuer == nil {
		return nil, false, ErrInvalid
	}
	return issuer.journal.CompletedCertificate(requestID,
		issuer.trust.Limits.MaxCertificateBytes)
}

// ForgetACMEOrder removes a binding only after the ACME state is terminal.
func (issuer *Issuer) ForgetACMEOrder(ref ledger.ACMEOrderRef) error {
	if issuer == nil {
		return ErrInvalid
	}
	return issuer.journal.ForgetACMEOrder(ref)
}

// ACMECertificateChain returns the exact issuer path configured for this
// log. Direct-key trust deliberately has no X.509 issuer chain.
func (issuer *Issuer) ACMECertificateChain() ([]*x509.Certificate, error) {
	if issuer == nil {
		return nil, ErrInvalid
	}
	if len(issuer.trust.CACertificateDER) == 0 {
		return nil, nil
	}
	chain := make([]*x509.Certificate, 0,
		1+len(issuer.trust.IntermediateDER))
	for _, der := range append([][]byte{issuer.trust.CACertificateDER},
		issuer.trust.IntermediateDER...) {
		certificate, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, err
		}
		chain = append(chain, certificate)
	}
	return chain, nil
}

func New(journal Log, view SigningView, mirror Mirror,
	trust certificate.Trust,
) (*Issuer, error) {
	return newIssuer(journal, view, mirror, trust, nil)
}

// NewWithLDP includes one noncritical, explicitly configured experimental
// LDP extension in each issued TBSCertificate before journal append.
func NewWithLDP(journal Log, view SigningView, mirror Mirror,
	trust certificate.Trust, experimentalOID, baseURI string,
	maxExtensionBytes int,
) (*Issuer, error) {
	extension, err := ldp.BuildExtension(experimentalOID,
		[]string{baseURI}, 1, maxExtensionBytes)
	if err != nil {
		return nil, err
	}
	return newIssuer(journal, view, mirror, trust, &extension)
}

func newIssuer(journal Log, view SigningView, mirror Mirror,
	trust certificate.Trust, ldpExtension *pkix.Extension,
) (*Issuer, error) {
	if nilStore(journal) || nilStore(view) || nilStore(mirror) ||
		trust.LogNumber == 0 || trust.CAPublic == nil ||
		trust.MirrorPublic == nil || trust.Revocation !=
		certificate.RevocationByPolicyNotRequired {
		return nil, ErrInvalid
	}
	trust.Now = time.Unix(1, 0)
	if err := trust.Validate(); err != nil {
		return nil, err
	}
	trust.Now = time.Time{}
	authorityKeyID := bytes.Clone(trust.CAID)
	if len(trust.CACertificateDER) != 0 {
		caCertificate, err := x509.ParseCertificate(trust.CACertificateDER)
		if err != nil {
			return nil, ErrInvalid
		}
		if len(caCertificate.SubjectKeyId) != 0 {
			authorityKeyID = bytes.Clone(caCertificate.SubjectKeyId)
		}
	}
	origin, err := certificate.LogOrigin(trust.CAID, trust.LogNumber)
	if err != nil {
		return nil, err
	}
	state, err := journal.State()
	if err != nil || state.Origin != origin {
		return nil, ErrInvalid
	}
	caPublic, err := mldsa.NewPublicKey(trust.CAPublic.Parameters(),
		trust.CAPublic.Bytes())
	if err != nil {
		return nil, err
	}
	mirrorPublic, err := mldsa.NewPublicKey(trust.MirrorPublic.Parameters(),
		trust.MirrorPublic.Bytes())
	if err != nil {
		return nil, err
	}
	trust.CAPublic = caPublic
	trust.MirrorPublic = mirrorPublic
	trust.CAID = bytes.Clone(trust.CAID)
	trust.MirrorID = bytes.Clone(trust.MirrorID)
	trust.CACertificateDER = bytes.Clone(trust.CACertificateDER)
	trust.CRLDER = bytes.Clone(trust.CRLDER)
	if trust.Roots != nil {
		trust.Roots = trust.Roots.Clone()
	}
	if trust.IntermediateDER != nil {
		intermediates := make([][]byte, len(trust.IntermediateDER))
		for index, der := range trust.IntermediateDER {
			intermediates[index] = bytes.Clone(der)
		}
		trust.IntermediateDER = intermediates
	}
	if trust.RevokedRanges != nil {
		ranges := make([]certificate.SerialRange, len(trust.RevokedRanges))
		for index, interval := range trust.RevokedRanges {
			ranges[index] = certificate.SerialRange{
				Start: new(big.Int).Set(interval.Start),
				End:   new(big.Int).Set(interval.End),
			}
		}
		trust.RevokedRanges = ranges
	}
	return &Issuer{
		journal: journal, view: view, mirror: mirror, trust: trust,
		ldpExtension: ldpExtension, authorityKeyID: authorityKeyID,
		admission: &localAppendAdmission{},
	}, nil
}

// Submit appends the exact certificate entry and unsigned TBS atomically.
// The authority must first authenticate the operation, verify CSR possession,
// apply the provisioner and profile policy, and derive requestID from its own
// instance, principal, provisioner, operation, and request digest.
func (issuer *Issuer) Submit(requestID [32]byte, template *x509.Certificate,
	subjectSPKI []byte,
) (uint64, error) {
	return issuer.SubmitContext(context.Background(), requestID, template, subjectSPKI)
}

// SubmitContext checks cancellation before entering an append.
// Authorization, including any webhooks, runs before this critical section.
// With a shared-store issuer, a successful claim consumes requestID even if
// key admission subsequently refuses or the context is canceled. A definitive
// refusal records a not-appended result; an uncertain outcome is not such a
// refusal. Repeating the request does not authorize another uncertain append.
// An existing exact entry may still be observed without appending it again.
func (issuer *Issuer) SubmitContext(ctx context.Context, requestID [32]byte,
	template *x509.Certificate, subjectSPKI []byte,
) (uint64, error) {
	if issuer == nil || ctx == nil || template == nil || len(subjectSPKI) == 0 {
		return 0, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	subjectSPKI = bytes.Clone(subjectSPKI)
	if len(issuer.authorityKeyID) == 0 ||
		len(template.AuthorityKeyId) != 0 &&
			!bytes.Equal(template.AuthorityKeyId, issuer.authorityKeyID) {
		return 0, ErrInvalid
	}
	authorityKeyOID := asn1.ObjectIdentifier{2, 5, 29, 35}
	for _, extension := range template.Extensions {
		if extension.Id.Equal(authorityKeyOID) {
			return 0, ErrInvalid
		}
	}
	for _, extension := range template.ExtraExtensions {
		if extension.Id.Equal(authorityKeyOID) {
			return 0, ErrInvalid
		}
	}
	copyTemplate := *template
	copyTemplate.AuthorityKeyId = bytes.Clone(issuer.authorityKeyID)
	template = &copyTemplate
	if issuer.ldpExtension != nil {
		for _, extension := range template.Extensions {
			if extension.Id.Equal(issuer.ldpExtension.Id) {
				return 0, ErrInvalid
			}
		}
		for _, extension := range template.ExtraExtensions {
			if extension.Id.Equal(issuer.ldpExtension.Id) {
				return 0, ErrInvalid
			}
		}
		copyTemplate := *template
		copyTemplate.ExtraExtensions = append(
			append([]pkix.Extension(nil), template.ExtraExtensions...),
			*issuer.ldpExtension)
		template = &copyTemplate
	}
	var admission LocalAppendAdmission
	if issuer.admission != nil {
		admission = issuer.localAdmission()
	}
	if issuer.coordinator != nil {
		var index uint64
		err := issuer.coordinator.WithFencedPublication(ctx, func() error {
			var appendErr error
			index, appendErr = issuer.submitFenced(ctx, requestID, template, subjectSPKI, admission)
			return appendErr
		})
		return index, err
	}
	if issuer.effects != nil {
		return issuer.submitFenced(ctx, requestID, template, subjectSPKI, admission)
	}
	if issuer.admission == nil {
		return 0, ErrInvalid
	}
	if admission != nil {
		var index uint64
		err := admission(ctx, bytes.Clone(subjectSPKI), func() error {
			var err error
			index, err = issuer.appendLocal(requestID, template, subjectSPKI)
			return err
		})
		return index, err
	}
	return issuer.appendLocal(requestID, template, subjectSPKI)
}

func (issuer *Issuer) appendLocal(requestID [32]byte, template *x509.Certificate, subjectSPKI []byte) (uint64, error) {
	return issuer.journal.AppendAuthorizedIssuance(requestID,
		func(index uint64) ([]byte, []byte, error) {
			entry, tbs, err := certificate.BuildEntry(template, subjectSPKI,
				issuer.trust.CAID, issuer.trust.LogNumber, index,
				issuer.trust.Limits)
			return entry, tbs, err
		},
		func(index uint64, priorTBS []byte) error {
			if len(priorTBS) > issuer.trust.Limits.MaxCertificateBytes {
				return ledger.ErrCorrupt
			}
			_, currentTBS, err := certificate.BuildEntry(template, subjectSPKI,
				issuer.trust.CAID, issuer.trust.LogNumber, index,
				issuer.trust.Limits)
			if err != nil {
				return err
			}
			if !certificate.SameAuthorizedContent(priorTBS, currentTBS) {
				return ledger.ErrConflict
			}
			return nil
		})
}

// Complete returns a certificate only after the covering checkpoint was
// published and both subtree signatures independently verify. It can run
// after request cancellation or process restart using the durable TBS.
func (issuer *Issuer) Complete(ctx context.Context, requestID [32]byte,
	now time.Time,
) ([]byte, error) {
	if issuer == nil || ctx == nil || now.IsZero() {
		return nil, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if issuer.coordinator == nil {
		return issuer.complete(ctx, requestID, now)
	}
	// The worker must observe the durable marker only when quiescent. Keep
	// both subtree signatures and certificate persistence in the same turn.
	var der []byte
	err := issuer.coordinator.WithFencedPublication(ctx, func() error {
		var completeErr error
		der, completeErr = issuer.complete(ctx, requestID, now)
		return completeErr
	})
	return der, err
}

func (issuer *Issuer) complete(ctx context.Context, requestID [32]byte,
	now time.Time,
) ([]byte, error) {
	var completionEffects CompletionEffectClaimer
	if issuer.effects != nil {
		if issuer.completionClaims == nil {
			return nil, ErrInvalid
		}
		var err error
		completionEffects, err = issuer.completionClaims(ctx, requestID)
		if err != nil {
			return nil, err
		}
		if completionEffects == nil || completionEffects.Generation() == 0 ||
			completionEffects.Generation() != issuer.effects.Generation() {
			return nil, ErrInvalid
		}
	}
	index, tbs, err := issuer.journal.IssuancePayload(requestID)
	if err != nil {
		return nil, err
	}
	if len(tbs) == 0 || len(tbs) > issuer.trust.Limits.MaxCertificateBytes {
		return nil, ErrInvalid
	}
	stored, err := issuer.journal.Entry(index)
	if err != nil {
		return nil, err
	}
	entry, err := certificate.EntryFromTBS(tbs, nil)
	if err != nil || !bytes.Equal(entry, stored) {
		return nil, ErrInvalid
	}
	completed, found, err := issuer.journal.CompletedCertificate(requestID,
		issuer.trust.Limits.MaxCertificateBytes)
	if err != nil {
		return nil, err
	}
	if found {
		if completionEffects != nil {
			if err := issuer.validateHistoricalCompleted(ctx, completed,
				tbs, index, now); err != nil {
				return nil, err
			}
			serial := uint64(issuer.trust.LogNumber)<<48 | index
			completed, _, err = issuer.journal.SaveCompletedCertificateFenced(
				completionEffects, requestID, serial, completed,
				issuer.trust.Limits.MaxCertificateBytes)
			if err != nil {
				return nil, err
			}
			return completed, nil
		}
		return issuer.validateStoredCompleted(ctx, completed, tbs, index, now)
	}
	start, end, err := issuer.journal.PublicationInterval(index)
	if err == ledger.ErrPublicationPending {
		return nil, ErrPending
	}
	if err != nil {
		return nil, err
	}
	left, right, err := merkle.Cover(start, end)
	if err != nil {
		return nil, err
	}
	selected := left
	if index >= left.End {
		selected = right
	}
	if index < selected.Start || index >= selected.End {
		return nil, ErrInvalid
	}
	hash, err := issuer.journal.RangeHash(selected.Start, selected.End)
	if err != nil {
		return nil, err
	}
	inclusion, err := issuer.journal.InclusionProof(selected.Start, selected.End, index)
	if err != nil || !merkle.VerifyInclusion(selected.Start, selected.End,
		index, merkle.LeafHash(stored), inclusion, hash) {
		return nil, ErrInvalid
	}
	viewState, _, err := issuer.view.State()
	if err != nil {
		return nil, err
	}
	if viewState.Size < end {
		return nil, ErrPending
	}
	caProof, err := issuer.journal.SubtreeConsistencyProof(selected.Start,
		selected.End, viewState.Size)
	if err != nil || !merkle.VerifyConsistency(viewState.Size,
		selected.Start, selected.End, caProof, hash, viewState.Root) {
		return nil, ErrInvalid
	}
	var caSignature cosign.Signature
	var caClaim effect.Claim
	if completionEffects != nil {
		caSignature, caClaim, err = issuer.view.SignSubtreeFenced(ctx,
			completionEffects, selected.Start, selected.End, hash, caProof)
	} else {
		caSignature, err = issuer.view.SignSubtree(ctx, selected.Start,
			selected.End, hash, caProof)
	}
	if err != nil {
		return nil, err
	}
	var mirrorState checkpoint.State
	var mirrorCheckpoint cosign.Signature
	if completionEffects != nil {
		mirrorState, mirrorCheckpoint, found, err =
			issuer.mirror.(fencedMirror).LatestSignatureFenced(ctx)
	} else {
		mirrorState, mirrorCheckpoint, found, err =
			issuer.mirror.LatestSignature(ctx)
	}
	if err != nil {
		return nil, err
	}
	if !found || mirrorState.Size < end {
		return nil, ErrPending
	}
	actualMirrorRoot, err := issuer.journal.RootAt(mirrorState.Size)
	if err != nil || actualMirrorRoot != mirrorState.Root {
		return nil, ErrInvalid
	}
	mirrorProof, err := issuer.journal.SubtreeConsistencyProof(selected.Start,
		selected.End, mirrorState.Size)
	if err != nil || !merkle.VerifyConsistency(mirrorState.Size,
		selected.Start, selected.End, mirrorProof, hash, mirrorState.Root) {
		return nil, ErrInvalid
	}
	var mirrorSignature cosign.Signature
	var mirrorClaim effect.Claim
	var mirrorResultHash [32]byte
	if completionEffects != nil {
		mirrorSignature, mirrorClaim, mirrorResultHash, err =
			issuer.signMirrorSubtreeFenced(ctx,
				completionEffects,
				mirrorState, mirrorCheckpoint, selected.Start,
				selected.End, hash, mirrorProof)
	} else {
		mirrorSignature, err = issuer.mirror.SignSubtree(ctx, mirrorState,
			mirrorCheckpoint, selected.Start, selected.End,
			hash, mirrorProof)
	}
	if err != nil {
		return nil, err
	}
	proof := merkle.Proof{
		Subtree: selected, Inclusion: inclusion,
		Signatures: []merkle.Cosignature{
			{ID: bytes.Clone(issuer.trust.CAID), Signature: caSignature.Bytes},
			{ID: bytes.Clone(issuer.trust.MirrorID), Signature: mirrorSignature.Bytes},
		},
	}
	if len(proof.Signatures[0].ID) == len(proof.Signatures[1].ID) &&
		bytes.Compare(proof.Signatures[0].ID, proof.Signatures[1].ID) > 0 ||
		len(proof.Signatures[0].ID) > len(proof.Signatures[1].ID) {
		proof.Signatures[0], proof.Signatures[1] =
			proof.Signatures[1], proof.Signatures[0]
	}
	der, err := certificate.Assemble(tbs, proof, issuer.trust.Limits)
	if err != nil {
		return nil, err
	}
	if _, err := issuer.validateCompleted(der, tbs, index, now); err != nil {
		return nil, err
	}
	serial := uint64(issuer.trust.LogNumber)<<48 | index
	if completionEffects != nil {
		caResult, err := json.Marshal(caSignature)
		if err != nil {
			return nil, err
		}
		certificateClaim, err := ledger.CompletedCertificateClaim(
			completionEffects.Generation(), requestID, serial,
			sha256.Sum256(der))
		if err != nil {
			return nil, err
		}
		if err := completionEffects.PrepareCertificatePersistence(
			CompletionEvidence{
				RequestID:        requestID,
				Certificate:      certificateClaim,
				CA:               caClaim,
				Mirror:           mirrorClaim,
				CAResultHash:     sha256.Sum256(caResult),
				MirrorResultHash: mirrorResultHash,
			}); err != nil {
			return nil, err
		}
		completed, _, err = issuer.journal.SaveCompletedCertificateFenced(
			completionEffects, requestID, serial, der,
			issuer.trust.Limits.MaxCertificateBytes)
	} else {
		// A subtree may cover several already appended entries. Do not
		// hold a local key exclusion across those signing calls. The first
		// durable certificate result is the guarded publication boundary;
		// a block that wins before it prevents returning a new certificate.
		save := func() error {
			var saveErr error
			completed, saveErr = issuer.journal.SaveCompletedCertificate(
				requestID, serial, der,
				issuer.trust.Limits.MaxCertificateBytes)
			return saveErr
		}
		if admission := issuer.localCompletionAdmission(); admission != nil {
			leaf, parseErr := x509.ParseCertificate(der)
			if parseErr != nil {
				return nil, ErrInvalid
			}
			err = admission(ctx, bytes.Clone(leaf.RawSubjectPublicKeyInfo), save)
		} else {
			err = save()
		}
	}
	if err != nil {
		return nil, err
	}
	return issuer.validateCompleted(completed, tbs, index, now)
}

// ContainsCompletedSerial reports whether this log durably completed a
// certificate with the given serial. The serial alone is not a credential.
func (issuer *Issuer) ContainsCompletedSerial(serial uint64) (bool, error) {
	if issuer == nil {
		return false, ErrInvalid
	}
	return issuer.journal.ContainsCompletedSerial(serial)
}

// MatchesCompletedCertificate checks the exact durable DER in this log. It is
// required when selecting an issuer for an individual revocation.
func (issuer *Issuer) MatchesCompletedCertificate(serial uint64,
	der []byte,
) (bool, error) {
	if issuer == nil {
		return false, ErrInvalid
	}
	return issuer.journal.MatchesCompletedCertificate(serial, der)
}

func (issuer *Issuer) validateCompleted(der, tbs []byte, index uint64,
	now time.Time,
) ([]byte, error) {
	trust := issuer.trust
	trust.Now = now
	parsed, err := certificate.VerifyStandalone(der, trust)
	if err != nil || !bytes.Equal(parsed.RawTBSCertificate, tbs) ||
		parsed.SerialNumber.Uint64() != uint64(trust.LogNumber)<<48|index {
		return nil, ErrInvalid
	}
	return der, nil
}
