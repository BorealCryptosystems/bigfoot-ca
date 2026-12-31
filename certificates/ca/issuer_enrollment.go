// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"errors"

	"github.com/google/uuid"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/issuers"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
)

// IssuerEnrollmentFile requests a CSR for an existing selected key in a
// caller-owned registry. ID and Generation are canonical nonzero UUIDs chosen
// and retained by the operator. Subject, public key and provider fields follow
// IssuerInitializationFile. Use fresh key material and identifiers for a new
// attempt. The DN of an interrupted request remains available until a CSR or
// imported path commits. Reusing a committed DN across generations requires
// the separately approved continuity procedure.
type IssuerEnrollmentFile struct {
	ID            string               `json:"id"`
	Generation    string               `json:"generation"`
	Subject       pkix.Name            `json:"subject"`
	PublicKeyFile string               `json:"publicKeyFile"`
	Source        IssuerSourceFile     `json:"source"`
	TokenManagers []IssuerTokenManager `json:"tokenManagers,omitempty"`
	OtherRoles    [][]byte             `json:"otherRoles"`
}

// IssuerEnrollmentResult contains public references and the exact CSR saved
// before it was returned. It includes no private key or provider credential.
type IssuerEnrollmentResult struct {
	ID         uuid.UUID
	Generation uuid.UUID
	KeyRef     registry.Digest
	CSR        []byte
}

// CreateIssuerCSR reserves a new enrollment and calls its signer at most once.
// It refuses an ID already completed at inspection; concurrent completion may
// return the stored original, never a second signature. Read Store.EnrollmentCSR
// to retrieve those bytes without a signer. An uncertain record remains uncertain even
// after correcting credentials. The caller owns store and must close it.
// Files and their ancestors must be operator-controlled with all other writers
// stopped. Cancellation is checked between stages, not inside synchronous
// provider calls. An error after signing can follow a durable completed result.
// A concurrent request or import can win the DN while signing. In that
// case this signature is discarded and no CSR is returned or replayed.
// No key generation, anchor approval, chain import or activation is performed.
func CreateIssuerCSR(ctx context.Context, store *registry.Store, filename string) (result *IssuerEnrollmentResult, err error) {
	owned := &LocalIssuerService{}
	defer func() {
		if !errors.Is(err, issuers.ErrClose) {
			err = errors.Join(err, owned.Close())
		}
	}()
	return createIssuerCSR(ctx, store, filename, owned, false)
}

func createIssuerCSR(ctx context.Context, store *registry.Store, filename string, owned *LocalIssuerService, live bool) (result *IssuerEnrollmentResult, err error) {
	if ctx == nil || store == nil {
		return nil, registry.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	raw, err := readIssuerFile(filename, config.MaxConfigurationFileSize)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	var doc IssuerEnrollmentFile
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if checkIssuerJSON(raw) != nil || d.Decode(&doc) != nil ||
		doc.OtherRoles == nil || len(doc.OtherRoles) >= registry.MaxPlanBindings ||
		len(doc.TokenManagers) > 1 || len(doc.Subject.Names) != 0 || len(doc.Subject.ExtraNames) != 0 {
		return nil, ErrIssuerServiceFile
	}
	id, err := uuid.Parse(doc.ID)
	if err != nil || id == uuid.Nil || id.String() != doc.ID {
		return nil, ErrIssuerServiceFile
	}
	generation, err := uuid.Parse(doc.Generation)
	if err != nil || generation == uuid.Nil || generation.String() != doc.Generation {
		return nil, ErrIssuerServiceFile
	}
	_, _, err = store.EnrollmentCSR(id)
	if err == nil {
		return nil, registry.ErrConflict
	}
	if !errors.Is(err, registry.ErrMissing) {
		return nil, err
	}
	name, err := asn1.Marshal(doc.Subject.ToRDNSequence())
	if err != nil {
		return nil, ErrIssuerServiceFile
	}
	if _, err := identity.ParseDN(name); err != nil {
		return nil, ErrIssuerServiceFile
	}
	spki, err := initialIssuerSPKI(doc.PublicKeyFile)
	if err != nil {
		return nil, err
	}
	_, profile, err := decision.ParseSigningKey(spki)
	if err != nil || initialIssuerRoles(spki, doc.OtherRoles) != nil {
		return nil, issuers.ErrConflict
	}
	reader, err := newIssuerSourceReader(owned, doc.TokenManagers)
	if err != nil {
		return nil, err
	}
	defer reader.clearSecrets()
	source, err := reader.source(ctx, doc.Source, profile, spki, 0)
	if err != nil {
		return nil, err
	}
	if len(reader.opened) != len(reader.managers) {
		return nil, ErrIssuerServiceFile
	}
	if doc.Source.KeyRef != "" {
		expected, err := issuerDigest(doc.Source.KeyRef)
		if err != nil || expected != source.Reference() {
			return nil, issuers.ErrSource
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	enrollment := registry.Enrollment{
		ID:         id,
		Generation: generation,
		KeyRef:     source.Reference(),
		SubjectDER: name,
		SPKI:       spki,
	}
	var csr []byte
	if live {
		csr, err = issuers.PrepareLiveCSR(ctx, store, enrollment, source)
	} else {
		csr, err = issuers.PrepareCSR(store, enrollment, source)
	}
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return &IssuerEnrollmentResult{
		ID:         id,
		Generation: generation,
		KeyRef:     source.Reference(),
		CSR:        csr,
	}, nil
}
