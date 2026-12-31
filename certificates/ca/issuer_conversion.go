// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"math"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/issuers"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/conversion"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
)

// IssuerConversionFile describes a stopped, sealed local source and the
// existing key that will prove possession. Plan may be omitted for inspection;
// applying requires an independently approved complete plan. Source and Plan
// retain the conversion package's JSON representation, including byte arrays
// encoded as base64 and Digest values encoded as arrays of 32 integers.
// OtherRoles is the complete public SPKI inventory, explicitly [] if empty.
// No field contains an inline password, private key or authentication token.
type IssuerConversionFile struct {
	Source        conversion.Source    `json:"source"`
	Plan          *conversion.Plan     `json:"plan,omitempty"`
	PublicKeyFile string               `json:"publicKeyFile"`
	Key           IssuerSourceFile     `json:"key"`
	TokenManagers []IssuerTokenManager `json:"tokenManagers,omitempty"`
	OtherRoles    [][]byte             `json:"otherRoles"`
}

// IssuerConversionInspection contains public observations, not an approval.
// KeyRef identifies the selected provider; inspection does not sign a challenge
// or establish possession. Unknown inventory entries prevent conversion.
type IssuerConversionInspection struct {
	Inventory conversion.Inventory
	Orders    []conversion.OrderResolution
	KeyRef    registry.Digest
	PublicKey registry.Digest
}

// InspectIssuerConversion reads a sealed copy through nosql and reports the
// historical order evidence and selected key reference for independent review.
// maxBytes is the positive admission limit for the complete JSON manifest;
// Source.Limits separately bounds physical copies and logical source records.
// The file and every source, work directory and ancestor must be controlled by
// the local operator, with writers stopped. Provider configuration may open
// its existing manager; no signer or new key is created. Cancellation is checked
// between stages and cannot interrupt synchronous copying or provider calls.
func InspectIssuerConversion(ctx context.Context, filename string, maxBytes int) (result IssuerConversionInspection, err error) {
	doc, err := readIssuerConversion(ctx, filename, maxBytes)
	if err != nil {
		return result, err
	}
	err = withConversionKey(ctx, doc, func(source issuers.Source, spki []byte) error {
		result.KeyRef = source.Reference()
		result.PublicKey = sha256.Sum256(spki)
		var inspectErr error
		result.Inventory, inspectErr = conversion.Inspect(doc.Source)
		if inspectErr != nil {
			return inspectErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		result.Orders, inspectErr = conversion.InspectOrders(ctx, doc.Source)
		return errors.Join(inspectErr, ctx.Err())
	})
	return result, err
}

// ConvertIssuerRegistry applies the explicit plan to a previously absent
// target. It uses the existing provider's possession check, never substitutes
// its key reference into the approved plan, creates no CSR, and issues no
// certificate or CRL. Source inspection does not constitute operator approval.
//
// Retain the report and original frozen evidence independently. A returned
// error can follow durable cutover, including a provider close failure; it
// never authorizes a retry or reopening the original source for writing.
// An incomplete target cannot be continued. The caller owns output persistence.
// Input custody, limits and cancellation follow InspectIssuerConversion.
func ConvertIssuerRegistry(ctx context.Context, directory, filename string, maxBytes int) (result conversion.Report, err error) {
	doc, err := readIssuerConversion(ctx, filename, maxBytes)
	if err != nil {
		return result, err
	}
	if !issuerFilePath(directory) || doc.Plan == nil || len(doc.Plan.Issuers) == 0 {
		return result, ErrIssuerServiceFile
	}
	err = withConversionKey(ctx, doc, func(source issuers.Source, expected []byte) error {
		first := doc.Plan.Issuers[0]
		if first.KeyRef != source.Reference() || len(first.Chain) == 0 {
			return issuers.ErrSource
		}
		issuer, parseErr := x509.ParseCertificate(first.Chain[len(first.Chain)-1])
		if parseErr != nil || !bytes.Equal(issuer.RawSubjectPublicKeyInfo, expected) {
			return issuers.ErrSource
		}
		var proofErr error
		var conversionErr error
		result, conversionErr = conversion.Convert(ctx, doc.Source, directory, *doc.Plan,
			func(site registry.Site, spki, challenge []byte) error {
				if !bytes.Equal(spki, expected) {
					proofErr = issuers.ErrSource
				} else if proofErr = ctx.Err(); proofErr == nil {
					proofErr = source.CheckPossession(site, spki, challenge)
				}
				return proofErr
			})
		return errors.Join(conversionErr, proofErr)
	})
	return result, err
}

func readIssuerConversion(ctx context.Context, filename string, maxBytes int) (doc IssuerConversionFile, err error) {
	if ctx == nil || maxBytes <= 0 || maxBytes == math.MaxInt {
		return doc, ErrIssuerServiceFile
	}
	if err = ctx.Err(); err != nil {
		return doc, err
	}
	raw, err := readIssuerFile(filename, maxBytes)
	if err != nil {
		return doc, err
	}
	defer clear(raw)
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if checkIssuerJSON(raw) != nil || d.Decode(&doc) != nil ||
		doc.OtherRoles == nil || len(doc.OtherRoles) >= registry.MaxPlanBindings || len(doc.TokenManagers) > 1 {
		return IssuerConversionFile{}, ErrIssuerServiceFile
	}
	return doc, ctx.Err()
}

func withConversionKey(ctx context.Context, doc IssuerConversionFile, use func(issuers.Source, []byte) error) (err error) {
	spki, err := initialIssuerSPKI(doc.PublicKeyFile)
	if err != nil {
		return err
	}
	_, profile, err := decision.ParseSigningKey(spki)
	if err != nil || initialIssuerRoles(spki, doc.OtherRoles) != nil {
		return issuers.ErrConflict
	}
	owned := &LocalIssuerService{}
	defer func() {
		if !errors.Is(err, issuers.ErrClose) {
			err = errors.Join(err, owned.Close())
		}
	}()
	reader, err := newIssuerSourceReader(owned, doc.TokenManagers)
	if err != nil {
		return err
	}
	defer reader.clearSecrets()
	source, err := reader.source(ctx, doc.Key, profile, spki, 0)
	if err != nil {
		return err
	}
	if len(reader.opened) != len(reader.managers) {
		return ErrIssuerServiceFile
	}
	if doc.Key.KeyRef != "" {
		want, parseErr := issuerDigest(doc.Key.KeyRef)
		if parseErr != nil || want != source.Reference() {
			return issuers.ErrSource
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return use(source, spki)
}
