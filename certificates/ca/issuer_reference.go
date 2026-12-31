// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"

	"github.com/google/uuid"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/maintenancecli"
)

var errIssuerFreshness = errors.New("issuer recovery requires an independent reference for the latest confirmed revision")

// This projection contains no local source, operator or grant. Its provenance
// depends on independent custody, not on a self-asserted signature or date.
type issuerReference struct {
	Authority uuid.UUID `json:"authority"`
	Epoch     uint64    `json:"epoch"`
	Revision  uint64    `json:"revision"`
	Candidate string    `json:"candidate"`
}

func confirmedIssuerReference(doc IssuerServiceFile, head registry.Revision) issuerReference {
	return issuerReference{doc.RegistryConfiguration.Site.Authority, doc.RegistryConfiguration.Epoch, head.Number, publicHex(head.Candidate)}
}

func readIssuerReference(path string) (issuerReference, error) {
	var ref issuerReference
	if localEndpoint(path) != nil {
		return ref, errIssuerFreshness
	}
	raw, err := maintenancecli.ReadOwnerOnlyFile(path, config.MaxConfigurationFileSize)
	if err != nil || json.Unmarshal(raw, &ref) != nil {
		return ref, errIssuerFreshness
	}
	canonical, err := json.Marshal(ref)
	if err != nil || !bytes.Equal(raw, canonical) {
		return ref, errIssuerFreshness
	}
	return ref, nil
}

// LoadIssuerServiceForRestore requires a separately retained public reference.
// The operator supplies the latest confirmed copy outside the affected backup.
// Agreement between jointly restored copies cannot prove freshness.
func LoadIssuerServiceForRestore(ctx context.Context, cfg *config.Config, filename, reference string) (*LocalIssuerService, error) {
	if reference == "" {
		return nil, errIssuerFreshness
	}
	return loadIssuerService(ctx, cfg, filename, authority.ReopenRevision, reference)
}

func checkIndependentReference(path, local string, expected issuerReference) error {
	got, err := readIssuerReference(path)
	if err != nil || got != expected || path == local {
		return errIssuerFreshness
	}
	a, err := os.Lstat(path)
	if err != nil {
		return errIssuerFreshness
	}
	if b, e := os.Lstat(local); e == nil {
		if os.SameFile(a, b) {
			return errIssuerFreshness
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return errIssuerFreshness
	}
	return nil
}

// The public copy may lead the private checkpoint by a committed transition
// after a crash. Check it against the verified chain before any replacement.
func (w *issuerWitness) retainedReference() (issuerReference, error) {
	path := w.path + ".revision"
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) && w.allowMissingReference {
		return confirmedIssuerReference(w.doc, w.doc.Revision), nil
	}
	return readIssuerReference(path)
}

func (w *issuerWitness) publishReference(head registry.Revision) error {
	path := w.path + ".revision"
	expected := confirmedIssuerReference(w.doc, head)
	if prior, err := readIssuerReference(path); err == nil && prior == expected {
		w.allowMissingReference = false
		return w.sync()
	}
	raw, err := json.Marshal(expected)
	if err != nil || w.replace(path, raw) != nil {
		return ErrIssuerServiceFile
	}
	w.allowMissingReference = false
	return w.sync()
}
