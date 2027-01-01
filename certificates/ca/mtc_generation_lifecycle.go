// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
)

type mtcGenerationLifecycleValidator struct {
	trust   certificate.Trust
	options mtcLifecycleOptions
	state   *truststate.GenerationStore
}

func (v *mtcGenerationLifecycleValidator) parameters() (certificate.Trust, mtcLifecycleOptions) {
	return v.trust, v.options
}

func openMTCGenerationLifecycleValidator(ctx context.Context, current certificate.Trust,
	options mtcLifecycleOptions, pin truststate.TrustInstancePin, excludedTargets ...[]byte,
) (mtcLifecycleValidator, io.Closer, error) {
	if ctx == nil || options.authorityID == "" || options.authorityID != pin.AuthorityID ||
		current.CAPublic == nil || !bytes.Equal(current.CAID, pin.CAID) ||
		!bytes.Equal(current.CAPublic.Bytes(), pin.CAPublic) {
		return nil, nil, errors.New("MTC lifecycle instance pin does not identify this CA")
	}
	state, owner, err := openMTCGenerationStores(ctx, options, pin, false, excludedTargets...)
	if err != nil {
		if generationUnavailableOnly(err) {
			log.Printf("MTC lifecycle validation unavailable; historical reads remain enabled: %v", err)
			return &mtcUnavailableLifecycleValidator{trust: current, options: options, cause: err}, nil, nil
		}
		return nil, nil, err
	}
	// Policy freshness and mirror authorization are checked for each use.
	// An expired policy or a transition awaiting the configured mirror does
	// not prevent the CA from serving already published certificates/proofs.
	validator := &mtcGenerationLifecycleValidator{trust: current, options: options, state: state}
	if _, err := validator.currentPolicy(ctx); err != nil {
		if ctx.Err() != nil {
			return nil, nil, errors.Join(err, ctx.Err(), owner.Close())
		}
		log.Printf("MTC lifecycle validation unavailable; historical reads remain enabled: %v", err)
	}
	return validator, owner, nil
}

func (v *mtcGenerationLifecycleValidator) currentPolicy(ctx context.Context) (truststate.GenerationSnapshot, error) {
	if v == nil || v.state == nil || ctx == nil {
		return truststate.GenerationSnapshot{}, errMTCUnavailable
	}
	snapshot, err := v.state.ReadGeneration(ctx, time.Now().UTC())
	if err != nil {
		return snapshot, err
	}
	if err := checkMTCGenerationOperationalPolicy(snapshot.Document, v.trust, v.options.authorityID, time.Now().UTC()); err != nil {
		return snapshot, err
	}
	return snapshot, nil
}

// This operational check does not replace full-quorum proof validation.
// A reader policy may deliberately require more signatures than CA+mirror.
func checkMTCGenerationOperationalPolicy(document truststate.TrustGenerationV1,
	current certificate.Trust, authority string, now time.Time,
) error {
	if document.Instance.AuthorityID != authority || current.CAPublic == nil || current.MirrorPublic == nil ||
		!bytes.Equal(document.Instance.CAID, current.CAID) || !bytes.Equal(document.Instance.CAPublic, current.CAPublic.Bytes()) ||
		document.Distribution != "c2sp-private" || !now.Before(time.Unix(document.ExpiresAt, 0)) ||
		current.LogNumber < document.LogRange.First || current.LogNumber > document.LogRange.Last {
		return errors.New("MTC lifecycle generation does not authorize the configured CA/log or is expired")
	}
	for _, signer := range document.Cosigners {
		if signer.Role == "mirror" && bytes.Equal(signer.ID, current.MirrorID) && bytes.Equal(signer.Public, current.MirrorPublic.Bytes()) {
			return nil
		}
	}
	return errors.New("MTC lifecycle generation does not authorize the configured operational mirror")
}

func (ca *CA) readMTCLifecycleCRL(maxBytes int) ([]byte, error) {
	if ca == nil || ca.auth == nil || maxBytes <= 0 {
		return nil, errors.New("MTC lifecycle CRL source is unavailable")
	}
	crl, err := ca.auth.GetCertificateRevocationList()
	if err != nil || crl == nil || len(crl.Data) == 0 || len(crl.Data) > maxBytes {
		return nil, errors.New("MTC lifecycle current CRL is unavailable or exceeds its bound")
	}
	return bytes.Clone(crl.Data), nil
}

func (v *mtcGenerationLifecycleValidator) VerifyPrevious(ctx context.Context, der []byte) (*x509.Certificate, error) {
	snapshot, err := v.currentPolicy(ctx)
	if err != nil {
		return nil, err
	}
	if _, err := certificate.ParseRepresentation(der, snapshot.Document.Limits); err != nil {
		return nil, err
	}
	var crl []byte
	if snapshot.Document.Revocation == "crl" {
		if v.options.readCRL == nil {
			return nil, errors.New("MTC lifecycle current CRL source is not configured")
		}
		crl, err = v.options.readCRL(snapshot.Document.MaxCRLBytes)
		if err != nil {
			return nil, err
		}
		if _, err := v.state.RefreshGenerationCRL(ctx, snapshot.Version, snapshot.Digest, crl, time.Now().UTC()); err != nil {
			return nil, err
		}
	}
	view, err := v.state.OpenVerifier(ctx, v.trust.LogNumber, crl, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	captured, err := view.Snapshot(ctx, time.Now().UTC())
	if err != nil || captured.Version != snapshot.Version || captured.Digest != snapshot.Digest {
		return nil, errors.Join(truststate.ErrGenerationChanged, err)
	}
	// This generation uses private distribution and retains no roots.
	// Under continuity, both encodings require the same live interval.
	// Never let the syntactic presence of cosignatures select a weaker path.
	var standaloneErr error
	if snapshot.Document.Continuity == nil {
		var verified *x509.Certificate
		verified, standaloneErr = view.VerifyStandaloneForLifecycle(ctx, der, time.Now().UTC())
		if standaloneErr == nil {
			return verified, nil
		}
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil || parsed.SerialNumber == nil || parsed.SerialNumber.Sign() <= 0 ||
		parsed.SerialNumber.BitLen() > 64 || uint16(parsed.SerialNumber.Uint64()>>48) != v.trust.LogNumber {
		return nil, errors.Join(standaloneErr, errMTCUnavailable)
	}
	limits := v.options.client
	reader := transport.GenerationDistributionClient{
		State: v.state, RPC: limits.RPC, LogNumber: v.trust.LogNumber,
		Limits: transport.GenerationDistributionLimits{
			MaxPolicyBytes: limits.MaxPolicyBytes, MaxCheckpointBytes: limits.MaxCheckpointBytes,
			MaxLandmarkBytes: limits.MaxLandmarkBytes, MaxActiveLandmarks: limits.MaxActiveLandmarks,
			MaxTileRequests: limits.MaxTileRequests, MaxCheckpointAge: limits.MaxCheckpointAge,
			MaxFutureSkew: limits.MaxFutureSkew,
		},
	}
	live, err := reader.FetchTrustedSubtree(ctx, parsed.SerialNumber.Uint64()&((1<<48)-1), crl)
	if err != nil {
		return nil, errors.Join(standaloneErr, err)
	}
	// Acquisition must not silently switch to a new generation after the
	// operational policy check above. Monotonic head advancement is allowed.
	if err := view.Current(ctx, time.Now().UTC()); err != nil {
		return nil, err
	}
	return live.VerifyRelativeForLifecycle(ctx, der, time.Now().UTC())
}

// Only a fully classified interrupted pair may disable validation while keeping
// historical reads available. A joined close, cancellation or storage error
// remains a startup failure and must not be discarded as mere unavailability.
func generationUnavailableOnly(err error) bool {
	if !errors.Is(err, truststate.ErrGenerationIncomplete) {
		return false
	}
	var classified func(error) bool
	classified = func(cause error) bool {
		switch cause {
		case truststate.ErrGenerationIncomplete, truststate.ErrGenerationPolicyMismatch,
			truststate.ErrGenerationHeadMismatch, truststate.ErrGenerationCRLMismatch:
			return true
		}
		joined, ok := cause.(interface{ Unwrap() []error })
		if !ok || len(joined.Unwrap()) == 0 {
			return false
		}
		for _, child := range joined.Unwrap() {
			if !classified(child) {
				return false
			}
		}
		return true
	}
	return classified(err)
}
