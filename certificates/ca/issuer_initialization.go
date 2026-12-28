// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/issuers"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/google/uuid"
)

// IssuerInitializationFile is an explicit local request to create a registry
// for one existing key. PublicKeyFile contains a single PUBLIC KEY PEM SPKI.
// Subject supports the standard pkix.Name fields, not Names or ExtraNames.
// Source selects exactly one provider. Its optional KeyRef, if set, must match
// that selection. OtherRoles is the complete public SPKI inventory of other
// managed roles; an explicit empty array is valid for an offline authority.
type IssuerInitializationFile struct {
	Engine        registry.Engine      `json:"engine"`
	Subject       pkix.Name            `json:"subject"`
	PublicKeyFile string               `json:"publicKeyFile"`
	Source        IssuerSourceFile     `json:"source"`
	TokenManagers []IssuerTokenManager `json:"tokenManagers,omitempty"`
	OtherRoles    [][]byte             `json:"otherRoles"`
}

// IssuerInitializationResult contains only public values. Retain Configuration
// independently before subsequently opening the registry. Generation is also
// the initialization attempt identifier. CSR contains the exact signed DER.
// Initialization neither approves an anchor nor activates an issuer.
type IssuerInitializationResult struct {
	Configuration registry.Config
	Generation    uuid.UUID
	CSR           []byte
}

// InitializeIssuerRegistry initializes a new, operator-controlled local site
// through registry/nosql. It signs one CSR with an existing key and binds its
// exact bytes to the first generation. The initial intent is durable before
// this signature. An existing site is refused, even if initialization failed;
// this entry point never resumes or generates a replacement CSR.
//
// Context cancellation is checked between stages. A synchronous provider call
// must return before its resources can be closed; cancellation does not prove
// that such a call had no effect. On error, durable site evidence is retained,
// managers are closed and no completed result is claimed. Protect the manifest,
// key files and all parent directories against concurrent replacement.
func InitializeIssuerRegistry(ctx context.Context, directory, filename string) (result *IssuerInitializationResult, err error) {
	if ctx == nil || !issuerFilePath(directory) {
		return nil, ErrIssuerServiceFile
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	raw, err := readIssuerFile(filename, config.MaxConfigurationFileSize)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	var doc IssuerInitializationFile
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if checkIssuerJSON(raw) != nil || decoder.Decode(&doc) != nil ||
		(doc.Engine != registry.Bolt && doc.Engine != registry.BadgerV1 && doc.Engine != registry.BadgerV2) ||
		doc.OtherRoles == nil || len(doc.OtherRoles) >= registry.MaxPlanBindings ||
		len(doc.TokenManagers) > 1 || len(doc.Subject.Names) != 0 || len(doc.Subject.ExtraNames) != 0 {
		return nil, ErrIssuerServiceFile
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
	owned := &LocalIssuerService{}
	defer func() {
		if errors.Is(err, issuers.ErrClose) {
			// Do not close a manager beneath a signer whose retirement failed.
			return
		}
		if closeErr := owned.Close(); closeErr != nil {
			result = nil
			err = errors.Join(err, closeErr)
		}
	}()
	reader, err := newIssuerSourceReader(owned, doc.TokenManagers)
	if err != nil {
		return nil, err
	}
	defer reader.clearSecrets()
	source, err := reader.source(ctx, doc.Source, profile, 0)
	if err != nil {
		return nil, err
	}
	if len(reader.opened) != len(reader.managers) {
		return nil, ErrIssuerServiceFile
	}
	if doc.Source.KeyRef != "" {
		want, err := issuerDigest(doc.Source.KeyRef)
		if err != nil || want != source.Reference() {
			return nil, issuers.ErrSource
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	site, err := registry.Begin(directory, doc.Engine, source.Reference(), sha256.Sum256(raw))
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	csr, err := source.CreateCSR(name, spki)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var proofErr error
	cfg, err := registry.Resume(directory, site, csr, func(site registry.Site, spki, challenge []byte) error {
		proofErr = source.CheckPossession(site, spki, challenge)
		return proofErr
	})
	if err != nil {
		return nil, errors.Join(err, proofErr)
	}
	owned.store, err = registry.Open(directory, cfg)
	if err != nil {
		return nil, err
	}
	_, err = owned.store.EnrollCSR(registry.Enrollment{
		ID:         site.Attempt,
		Generation: site.Attempt,
		KeyRef:     site.KeyPlan,
		SubjectDER: name,
		SPKI:       spki,
	}, nil)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return &IssuerInitializationResult{
		Configuration: cfg,
		Generation:    site.Attempt,
		CSR:           csr,
	}, nil
}

func initialIssuerSPKI(filename string) ([]byte, error) {
	raw, err := readIssuerFile(filename, composite.MaxTransportPEMObjectBytes)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	data := bytes.TrimSpace(raw)
	const begin = "-----BEGIN PUBLIC KEY-----"
	if !bytes.HasPrefix(data, []byte(begin)) || bytes.Count(data, []byte(begin)) != 1 {
		return nil, ErrIssuerServiceFile
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "PUBLIC KEY" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, ErrIssuerServiceFile
	}
	if _, err := identity.ParseSPKI(block.Bytes); err != nil {
		return nil, ErrIssuerServiceFile
	}
	return block.Bytes, nil
}

func initialIssuerRoles(spki []byte, roles [][]byte) error {
	keys := make([]identity.PublicKey, 0, len(roles)+1)
	for _, raw := range append([][]byte{spki}, roles...) {
		key, err := identity.ParseSPKI(raw)
		if err != nil {
			return issuers.ErrConflict
		}
		for _, prior := range keys {
			shared, err := key.SharesMaterial(prior)
			if err != nil || shared {
				return issuers.ErrConflict
			}
		}
		keys = append(keys, key)
	}
	return nil
}
