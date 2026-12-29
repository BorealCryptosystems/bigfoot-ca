// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
)

type mtcLifecycleTrustSource interface{ lifecycleTrustSource() }

type mtcLifecycleDerivedPolicy struct{ digest [32]byte }
type mtcLifecycleFilePolicy struct {
	digest  [32]byte
	payload []byte
}
type mtcLifecycleGeneration struct{ pin truststate.TrustInstancePin }

func (mtcLifecycleDerivedPolicy) lifecycleTrustSource() {}
func (mtcLifecycleFilePolicy) lifecycleTrustSource()    {}
func (mtcLifecycleGeneration) lifecycleTrustSource()    {}

func loadMTCLifecycleTrustSource(selected *config.MTCLifecycleConfig) (mtcLifecycleTrustSource, error) {
	if selected == nil {
		return nil, errMTCServices
	}
	if selected.TrustMode == "generation" {
		if selected.PolicyFile != "" || len(selected.PolicyDigest) != 0 || len(selected.InstancePinDigest) != sha256.Size {
			return nil, errors.New("MTC generation lifecycle refuses historical policy configuration")
		}
		data, err := readMTCFile(selected.InstancePinFile, selected.MaxPolicyBytes)
		digest := sha256.Sum256(data)
		if err != nil || !bytes.Equal(digest[:], selected.InstancePinDigest) {
			return nil, errors.New("MTC lifecycle instance pin is unavailable or differs from its approved digest")
		}
		pin, err := truststate.DecodeTrustInstancePin(data, selected.MaxPolicyBytes)
		if err != nil {
			return nil, err
		}
		return mtcLifecycleGeneration{pin: pin}, nil
	}
	if selected.TrustMode != "" || selected.InstancePinFile != "" || len(selected.InstancePinDigest) != 0 || len(selected.PolicyDigest) != sha256.Size {
		return nil, errors.New("invalid MTC lifecycle trust source")
	}
	var expected [sha256.Size]byte
	copy(expected[:], selected.PolicyDigest)
	if selected.PolicyFile == "" {
		return mtcLifecycleDerivedPolicy{digest: expected}, nil
	}
	policy, err := readMTCFile(selected.PolicyFile, selected.MaxPolicyBytes)
	if err != nil || sha256.Sum256(policy) != expected {
		return nil, errors.New("MTC lifecycle policy file is unavailable or differs from its pinned digest")
	}
	return mtcLifecycleFilePolicy{digest: expected, payload: policy}, nil
}

type mtcLifecycleValidator interface {
	VerifyPrevious(context.Context, []byte) (*x509.Certificate, error)
	parameters() (certificate.Trust, mtcLifecycleOptions)
}

func (v *mtcLegacyLifecycleValidator) parameters() (certificate.Trust, mtcLifecycleOptions) {
	return v.trust, v.options
}

// An interrupted generation disables only validation consumers. The service
// keeps its historical certificate/proof listeners; an explicit installation
// and restart are required to make this validator available again.
type mtcUnavailableLifecycleValidator struct {
	trust   certificate.Trust
	options mtcLifecycleOptions
	cause   error
}

func (v *mtcUnavailableLifecycleValidator) parameters() (certificate.Trust, mtcLifecycleOptions) {
	return v.trust, v.options
}

func (v *mtcUnavailableLifecycleValidator) VerifyPrevious(ctx context.Context, _ []byte) (*x509.Certificate, error) {
	if ctx == nil {
		return nil, errMTCUnavailable
	}
	return nil, errors.Join(errMTCUnavailable, v.cause, ctx.Err())
}
