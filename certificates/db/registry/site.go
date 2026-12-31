// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package registry owns a local X.509 issuance registry. The site is a
// private directory on a local filesystem under exclusive operator control.
// Its ancestors must not be writable by other principals. All participants,
// including offline tools, must honor the site lock. No local marker detects
// rollback of the entire site or a second copy on another volume.
package registry

import (
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"syscall"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/google/uuid"
)

const (
	intentFile  = "init.json"
	bindingFile = "keys.json"
	sealedFile  = "initialized.json"
	configFile  = "registry.json"
	dataDir     = "store"
	schema      = 1
	role        = "x509"
)

// Site is the immutable initial intent. KeyPlan identifies an operator-approved
// key manifest or provider reference, not a private key. The configuration
// fingerprint excludes the generated UUID and the registry's own marker.
type Site struct {
	Authority     uuid.UUID
	Attempt       uuid.UUID
	Domain        uuid.UUID
	Engine        Engine
	Role          string
	Schema        uint32
	KeyPlan       Digest
	Configuration Digest
	Source        Digest
}

// Config is published only after the database has durably acknowledged its
// copy. The caller pins these values independently in its service configuration.
type Config struct {
	Site      Site
	CSR       Digest
	PublicKey Digest
	Epoch     uint64
	Revision  uint64
}

func (s Site) valid() bool {
	return validID(s.Authority) && validID(s.Attempt) && validID(s.Domain) && s.Authority != s.Attempt &&
		s.Authority != s.Domain && s.Attempt != s.Domain && s.Role == role && s.Schema == schema &&
		(s.Engine == Bolt || s.Engine == BadgerV1 || s.Engine == BadgerV2 || s.Engine == PostgreSQL || s.Engine == MySQL || s.Engine == Memory) && present(s.KeyPlan) && present(s.Configuration)
}

func (c Config) valid() bool {
	return c.Site.valid() && present(c.CSR) && present(c.PublicKey) && validCounter(c.Epoch) && validCounter(c.Revision)
}

// PossessionCheck is the trusted local signer's verification boundary. It
// must verify the approved key plan, both signers for a composite, and a
// fresh signature on the given challenge against the supplied SPKI. It
// must never create a key. A nil verifier or any error refuses enrollment.
type PossessionCheck func(site Site, spki, challenge []byte) error

func derLimits() composite.DERLimits {
	return composite.DERLimits{MaxBytes: composite.MaxTransportChainDERBytes, MaxDepth: 32, MaxElements: 10000}
}

func requestKey(der []byte) ([]byte, error) {
	if len(der) == 0 || len(der) > maxDER {
		return nil, ErrInvalid
	}
	if r, err := x509.ParseCertificateRequest(der); err == nil && r.CheckSignature() == nil {
		return r.RawSubjectPublicKeyInfo, nil
	}
	if r, err := composite.ParseCertificateRequest(der, derLimits()); err == nil && r.VerifySignature(r.SubjectPublicKey()) == nil {
		if m, err := r.Metadata(); err == nil {
			return m.RawSubjectPublicKeyInfo, nil
		}
	}
	if r, err := composite.ParseSLHCertificateRequest(der, derLimits()); err == nil {
		if m, err := r.Metadata(); err == nil {
			return m.RawSubjectPublicKeyInfo, nil
		}
	}
	return nil, ErrInvalid
}

func validateEnrollment(s Site, csr []byte) (Config, []byte, error) {
	spki, err := requestKey(csr)
	if err != nil {
		return Config{}, nil, err
	}
	if _, err := identity.ParseSPKI(spki); err != nil {
		return Config{}, nil, ErrInvalid
	}
	return Config{Site: s, CSR: sha256.Sum256(csr), PublicKey: sha256.Sum256(spki), Epoch: 1, Revision: 1}, spki, nil
}

func checkMarker(tx transaction, c Config) error {
	m, err := read[Config](tx, encode([]byte("site")))
	if err != nil || !c.valid() || m != c {
		return ErrStore
	}
	return nil
}

// Preserve the uncertain outcome without returning a provider message,
// path, or serialized record. The phase is a constant owned by this package.
// Operators must reconcile the existing intent before taking further action.
func uncertainSite(phase string, cause error) error {
	var code syscall.Errno
	if errors.As(cause, &code) {
		return fmt.Errorf("%w: %s (system code %d)", ErrUncertain, phase, code)
	}
	return fmt.Errorf("%w: %s", ErrUncertain, phase)
}
