// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package conversion

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"net/netip"
	"reflect"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmedb "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/wire"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"
)

func orderNames(o *acme.Order) (map[acme.Identifier]bool, error) {
	names := make(map[acme.Identifier]bool)
	var marker bool
	for _, id := range o.Identifiers {
		switch id.Type {
		case acme.PoP:
			if marker || o.PoP == nil {
				return nil, ErrOrderConflict
			}
			marker = true
			continue
		case acme.DNS:
			id.Value = strings.ToLower(strings.TrimSuffix(id.Value, "."))
		case acme.IP:
			ip, err := netip.ParseAddr(id.Value)
			if err != nil || ip.Zone() != "" {
				return nil, ErrOrderConflict
			}
			id.Value = ip.Unmap().String()
		case acme.WireUser, acme.WireDevice, acme.PermanentIdentifier:
		default:
			return nil, ErrOrderConflict
		}
		if id.Value == "" || names[id] {
			return nil, ErrOrderConflict
		}
		names[id] = true
	}
	if len(names) == 0 || marker != (o.PoP != nil) {
		return nil, ErrOrderConflict
	}
	return names, nil
}

func issuedNamesMatch(leaf *x509.Certificate, names map[acme.Identifier]bool) bool {
	sans, err := x509util.ParseSubjectAlternativeNames(leaf)
	if err != nil || len(sans.EmailAddresses) != 0 || len(sans.HardwareModuleNames) != 0 ||
		sans.TPMHardwareDetails != (x509util.TPMHardwareDetails{}) ||
		len(sans.DNSNames)+len(sans.IPAddresses)+len(sans.URIs)+len(sans.PermanentIdentifiers) != len(names) {
		return false
	}
	seen := make(map[acme.Identifier]bool)
	for _, n := range sans.DNSNames {
		seen[acme.Identifier{Type: acme.DNS, Value: strings.ToLower(strings.TrimSuffix(n, "."))}] = true
	}
	for _, ip := range sans.IPAddresses {
		seen[acme.Identifier{Type: acme.IP, Value: ip.String()}] = true
	}
	for _, p := range sans.PermanentIdentifiers {
		if len(p.Assigner) != 0 {
			return false
		}
		seen[acme.Identifier{Type: acme.PermanentIdentifier, Value: p.Identifier}] = true
	}
	uris := make(map[string]bool)
	for _, uri := range sans.URIs {
		uris[uri.String()] = true
	}
	for id := range names {
		var uri string
		switch id.Type {
		case acme.WireUser:
			u, err := wire.ParseUserID(id.Value)
			if err != nil {
				return false
			}
			uri = u.Handle
		case acme.WireDevice:
			d, err := wire.ParseDeviceID(id.Value)
			if err != nil {
				return false
			}
			uri = d.ClientID
		default:
			if !seen[id] {
				return false
			}
			continue
		}
		if !uris[uri] {
			return false
		}
		delete(uris, uri)
	}
	return len(uris) == 0
}

func exactOrderChain(cert *acme.Certificate, chain [][]byte) bool {
	if len(chain) != len(cert.Intermediates)+1 || !bytes.Equal(chain[0], cert.Leaf.Raw) {
		return false
	}
	for i, issuer := range cert.Intermediates {
		if !bytes.Equal(issuer.Raw, chain[i+1]) {
			return false
		}
	}
	return true
}

func inspectOrderEffect(ctx context.Context, db *acmedb.DB, rows sourceRows, entry observedOrder) (orderEffect, error) {
	o := entry.order
	has := func(table string) bool {
		_, ok := rows[table][o.ID]
		return ok
	}
	classic := has(classicIntent) || has(classicStart) || has(classicResult)
	slh := has(slhIntent) || has(slhResult) || has("acme_slh_processing_result_v1")
	pop := has(popTrace) || has(popDER)
	if classic && slh || (classic || slh) && (o.PoP != nil || o.MTC != nil) || pop && o.PoP == nil {
		return noOrderEffect, ErrOrderConflict
	}
	if entry.leaf != nil {
		switch {
		case classic:
			if err := verifyClassicHistory(ctx, db, rows, entry); err != nil {
				return noOrderEffect, err
			}
		case slh:
			var result struct {
				Version             int
				OrderID             string
				Serial              string
				ChainDER            [][]byte
				CertificateDataJSON []byte
				ClaimAuthorized     bool
			}
			if has(slhIntent) || has("acme_slh_processing_result_v1") ||
				json.Unmarshal(rows[slhResult][o.ID], &result) != nil || result.Version != 3 ||
				!result.ClaimAuthorized || result.OrderID != o.ID ||
				result.Serial != entry.leaf.Leaf.SerialNumber.String() ||
				!exactOrderChain(entry.leaf, result.ChainDER) ||
				acme.ValidateClassicSQLCertificateData(result.CertificateDataJSON, o.ProvisionerID) != nil {
				return noOrderEffect, ErrOrderConflict
			}
		case pop:
			return noOrderEffect, ErrOrderConflict
		}
		return publishedOrder, nil
	}
	if o.MTC != nil || pop || has(classicStart) || has(classicResult) || has(slhResult) || has("acme_slh_processing_result_v1") {
		return possibleOrderEffect, nil
	}
	if o.Status != acme.StatusProcessing {
		if classic || slh {
			return noOrderEffect, ErrOrderConflict
		}
		return noOrderEffect, nil
	}
	// GetOrder already checked each processing intent with the native V3
	// decoder. Only a reservation with no durable claim is abortable.
	if has(classicIntent) {
		return reservedOrder, nil
	}
	if has(slhIntent) {
		var state struct{ State string }
		if json.Unmarshal(rows[slhIntent][o.ID], &state) == nil && state.State == "reserved-v1" {
			return reservedOrder, nil
		}
	}
	return possibleOrderEffect, nil
}

func verifyClassicHistory(ctx context.Context, db *acmedb.DB, rows sourceRows, entry observedOrder) error {
	o := entry.order
	var header struct{ Version int }
	if json.Unmarshal(rows[classicIntent][o.ID], &header) != nil {
		return ErrOrderConflict
	}
	switch header.Version {
	case 1:
		res, err := db.GetClassicLocalSignedResult(ctx, o.ID)
		if err != nil || !reflect.DeepEqual(res.Assignment, o.Assignment) || res.AccountID != o.AccountID || res.ProvisionerID != o.ProvisionerID ||
			!exactOrderChain(entry.leaf, res.ChainDER) ||
			acme.ValidateClassicSQLIssuedOrder(o, acme.ClassicLocalValidationView(res)) != nil {
			return ErrOrderConflict
		}
	case 3:
		res, err := db.GetClassicExternalSignedResult(ctx, o.ID)
		if err != nil || res.AccountID != o.AccountID || res.ProvisionerID != o.ProvisionerID ||
			!exactOrderChain(entry.leaf, res.ChainDER) ||
			acme.ValidateClassicExternalIssuedOrder(o, res) != nil {
			return ErrOrderConflict
		}
	default:
		return ErrOrderConflict
	}
	return nil
}
