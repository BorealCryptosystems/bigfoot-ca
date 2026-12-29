// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package issuer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ldp"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

const AppendEffectKind byte = ledger.AppendEffectKind

type fencedMirror interface {
	LatestSignatureFenced(context.Context) (checkpoint.State,
		cosign.Signature, bool, error)
	SignSubtreeFenced(context.Context, effect.Claim,
		checkpoint.State, cosign.Signature, uint64, uint64,
		merkle.Hash, []merkle.Hash) (cosign.Signature, error)
	LookupFencedEffect(context.Context, effect.Claim) (effect.Result,
		bool, error)
}

// CompletionEffectClaimer is scoped to one authorized request. Its Claim
// implementation must atomically check the ACME account, order, SQL clock,
// authority generation and pinned SQL lease when reserving a new signature.
// CompletedEffect only reads a historical result and grants no signing right.
type CompletionEffectClaimer interface {
	effect.Claimer
	CompletedEffect([32]byte) (effect.Claim, []byte, error)
	PrepareCertificatePersistence(CompletionEvidence) error
}

// CompletionEvidence binds the exact certificate persistence claim to the
// two complete signature results incorporated into its validated DER. Hashes
// cover full canonical SQL result bytes, not only raw ML-DSA signatures.
type CompletionEvidence struct {
	RequestID        [32]byte
	Certificate      effect.Claim
	CA               effect.Claim
	Mirror           effect.Claim
	CAResultHash     [32]byte
	MirrorResultHash [32]byte
}

type appendEffectResult struct {
	Version       int      `json:"version"`
	Status        string   `json:"status"`
	Index         uint64   `json:"index"`
	EntryDigest   [32]byte `json:"entryDigest"`
	PayloadDigest [32]byte `json:"payloadDigest"`
}

// NewFenced constructs an issuer whose effects require durable SQL claims.
// completionClaims must return an order-scoped claimer; the issuer never uses
// the unrestricted authority claimer to reserve a completion signature.
func NewFenced(journal Log, view SigningView, mirror Mirror,
	trust certificate.Trust, effects effect.Claimer,
	completionClaims func(context.Context, [32]byte) (CompletionEffectClaimer, error),
) (*Issuer, error) {
	return newFencedIssuer(journal, view, mirror, trust, effects,
		completionClaims, nil)
}

// NewFencedWithLDP includes the configured LDP extension before any fenced
// append or completion effect can be reserved.
func NewFencedWithLDP(journal Log, view SigningView, mirror Mirror,
	trust certificate.Trust, effects effect.Claimer,
	completionClaims func(context.Context, [32]byte) (CompletionEffectClaimer, error),
	experimentalOID, baseURI string, maxExtensionBytes int,
) (*Issuer, error) {
	extension, err := ldp.BuildExtension(experimentalOID,
		[]string{baseURI}, 1, maxExtensionBytes)
	if err != nil {
		return nil, err
	}
	return newFencedIssuer(journal, view, mirror, trust, effects,
		completionClaims, &extension)
}

func newFencedIssuer(journal Log, view SigningView, mirror Mirror,
	trust certificate.Trust, effects effect.Claimer,
	completionClaims func(context.Context, [32]byte) (CompletionEffectClaimer, error),
	ldpExtension *pkix.Extension,
) (*Issuer, error) {
	if effects == nil || effects.Generation() == 0 ||
		completionClaims == nil {
		return nil, ErrInvalid
	}
	if _, ok := mirror.(fencedMirror); !ok {
		return nil, ErrInvalid
	}
	issuer, err := newIssuer(journal, view, mirror, trust, ldpExtension)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(view.FencedPublicKeyBytes(),
		issuer.trust.CAPublic.Bytes()) {
		return nil, ErrInvalid
	}
	issuer.effects = effects
	issuer.completionClaims = completionClaims
	return issuer, nil
}

func appendClaim(effects effect.Claimer, requestID [32]byte,
	index uint64, entry, payload []byte,
) (effect.Claim, appendEffectResult, error) {
	claim, err := ledger.AppendEffectClaim(effects.Generation(),
		requestID, index, entry, payload)
	if err != nil {
		return effect.Claim{}, appendEffectResult{}, err
	}
	return claim, appendEffectResult{
		Version: 2, Status: "appended", Index: index,
		EntryDigest:   sha256.Sum256(entry),
		PayloadDigest: sha256.Sum256(payload),
	}, nil
}

func (issuer *Issuer) lookupFencedIssuance(requestID [32]byte) (
	uint64, []byte, []byte, bool, error,
) {
	limit := issuer.trust.Limits.MaxCertificateBytes
	return issuer.journal.LookupIssuance(requestID, limit, limit)
}

func (issuer *Issuer) submitFenced(ctx context.Context, requestID [32]byte,
	template *x509.Certificate, subjectSPKI []byte, admission LocalAppendAdmission,
) (uint64, error) {
	if requestID == [32]byte{} || issuer.effects == nil {
		return 0, ErrInvalid
	}
	priorIndex, priorEntry, priorPayload, found, err :=
		issuer.lookupFencedIssuance(requestID)
	if err != nil {
		return 0, err
	}
	if found {
		boundEntry, err := certificate.EntryFromTBS(priorPayload, nil)
		if err != nil || !bytes.Equal(boundEntry, priorEntry) {
			return 0, ledger.ErrCorrupt
		}
		_, currentPayload, err := certificate.BuildEntry(template,
			subjectSPKI, issuer.trust.CAID, issuer.trust.LogNumber,
			priorIndex, issuer.trust.Limits)
		if err != nil || !certificate.SameAuthorizedContent(priorPayload,
			currentPayload) {
			return 0, ledger.ErrConflict
		}
		claim, result, err := appendClaim(issuer.effects, requestID,
			priorIndex, priorEntry, priorPayload)
		if err != nil {
			return 0, err
		}
		wire, err := json.Marshal(result)
		if err != nil {
			return 0, err
		}
		stored, complete, err := issuer.effects.Result(claim)
		if err != nil {
			return 0, err
		}
		if complete && !bytes.Equal(stored, wire) {
			return 0, ledger.ErrConflict
		}
		if !complete {
			if err := issuer.effects.Complete(claim, wire); err != nil {
				return 0, err
			}
		}
		return priorIndex, nil
	}
	state, err := issuer.journal.State()
	if err != nil {
		return 0, err
	}
	index := state.Size
	entry, payload, err := certificate.BuildEntry(template,
		subjectSPKI, issuer.trust.CAID, issuer.trust.LogNumber,
		index, issuer.trust.Limits)
	if err != nil {
		return 0, err
	}
	if len(entry) > issuer.trust.Limits.MaxCertificateBytes {
		return 0, ErrInvalid
	}
	claim, result, err := appendClaim(issuer.effects, requestID,
		index, entry, payload)
	if err != nil {
		return 0, err
	}
	if err := issuer.effects.Claim(claim); err != nil {
		return 0, err
	}
	appendEntry := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		_, err := issuer.journal.AppendFencedIssuance(
			issuer.effects, claim, requestID, index, entry, payload)
		return err
	}
	var appendErr error
	if admission != nil {
		appendErr = admission(ctx, bytes.Clone(subjectSPKI), appendEntry)
	} else {
		appendErr = appendEntry()
	}
	observedIndex, observedEntry, observedPayload, observed, readErr :=
		issuer.lookupFencedIssuance(requestID)
	if readErr != nil {
		return 0, errors.Join(appendErr, readErr)
	}
	if observed {
		if observedIndex != index || !bytes.Equal(observedEntry, entry) ||
			!bytes.Equal(observedPayload, payload) {
			return 0, ledger.ErrConflict
		}
		wire, err := json.Marshal(result)
		if err != nil {
			return 0, err
		}
		if err := issuer.effects.Complete(claim, wire); err != nil {
			return 0, err
		}
		return index, nil
	}
	if appendErr == nil {
		return 0, ledger.ErrCorrupt
	}
	if errors.Is(appendErr, ledger.ErrUncertain) {
		return 0, appendErr
	}
	result.Status = "not-appended"
	wire, err := json.Marshal(result)
	if err != nil {
		return 0, err
	}
	if err := issuer.effects.Complete(claim, wire); err != nil {
		return 0, errors.Join(appendErr, err)
	}
	return 0, appendErr
}
