// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"encoding/hex"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
)

// These output-only views keep registry persistence encodings unchanged.
// Every digest in the CLI report is lower-case hexadecimal, suitable for
// the observation file and --retire-key.
type inventoryPathJSON struct {
	registry.Path
	Version string
	Chain   string
}
type inventoryRevisionJSON struct {
	registry.Revision
	Candidate string
}
type inventoryCertificateJSON struct {
	registry.InventoryCertificate
	Fingerprint string
	Key         string
	Components  []string
}
type inventoryArchivedPathJSON struct {
	Path         inventoryPathJSON
	Certificates []inventoryCertificateJSON
}
type inventoryRevocationJSON struct {
	registry.InventoryRevocation
	Scope string
}
type inventoryIssuanceJSON struct {
	registry.InventoryIssuance
	Path       inventoryPathJSON
	Leaf       *inventoryCertificateJSON
	Revocation *inventoryRevocationJSON
}
type inventoryCRLJSON struct {
	registry.InventoryCRL
	Scope       string
	Owner       inventoryPathJSON
	Fingerprint string
}
type inventoryCRLStatusJSON struct {
	registry.InventoryCRLStatus
	Scope       string
	Fingerprint string
}
type publicInventoryJSON struct {
	registry.PublicInventory
	Revision  inventoryRevisionJSON
	Anchors   []inventoryCertificateJSON
	Paths     []inventoryArchivedPathJSON
	Issuances []inventoryIssuanceJSON
	CRLs      []inventoryCRLJSON
}
type observedDependenciesJSON struct {
	registry.ObservedDependencies
	SelectedPath inventoryPathJSON
	Chain        []inventoryCertificateJSON
	CRL          *inventoryCRLJSON
	Affected     []string
}
type clientDependenciesJSON struct {
	registry.ClientDependencies
	Observations []observedDependenciesJSON
}
type inventoryReportJSON struct {
	registry.InventoryReport
	Inventory      publicInventoryJSON
	RetirementKeys []string
	Clients        []clientDependenciesJSON
	CurrentCRLs    []inventoryCRLStatusJSON
}

func inventoryHex(d registry.Digest) string { return hex.EncodeToString(d[:]) }
func inventoryHexes(ds []registry.Digest) []string {
	out := make([]string, 0, len(ds))
	for _, d := range ds {
		out = append(out, inventoryHex(d))
	}
	return out
}
func inventoryPathView(p registry.Path) inventoryPathJSON {
	return inventoryPathJSON{Path: p, Version: inventoryHex(p.Version), Chain: inventoryHex(p.Chain)}
}
func inventoryCertificateView(c registry.InventoryCertificate) inventoryCertificateJSON {
	return inventoryCertificateJSON{InventoryCertificate: c, Fingerprint: inventoryHex(c.Fingerprint), Key: inventoryHex(c.Key), Components: inventoryHexes(c.Components)}
}
func inventoryCertificateViews(cs []registry.InventoryCertificate) []inventoryCertificateJSON {
	out := make([]inventoryCertificateJSON, 0, len(cs))
	for _, c := range cs {
		out = append(out, inventoryCertificateView(c))
	}
	return out
}
func inventoryCRLView(c registry.InventoryCRL) inventoryCRLJSON {
	return inventoryCRLJSON{InventoryCRL: c, Scope: inventoryHex(c.Scope), Owner: inventoryPathView(c.Owner), Fingerprint: inventoryHex(c.Fingerprint)}
}
func inventoryJSONView(r registry.InventoryReport) inventoryReportJSON {
	inv := r.Inventory
	out := inventoryReportJSON{
		InventoryReport: r, RetirementKeys: inventoryHexes(r.RetirementKeys),
		Inventory: publicInventoryJSON{PublicInventory: inv,
			Revision: inventoryRevisionJSON{Revision: inv.Revision, Candidate: inventoryHex(inv.Revision.Candidate)},
			Anchors:  inventoryCertificateViews(inv.Anchors)},
	}
	for _, p := range inv.Paths {
		out.Inventory.Paths = append(out.Inventory.Paths, inventoryArchivedPathJSON{Path: inventoryPathView(p.Path), Certificates: inventoryCertificateViews(p.Certificates)})
	}
	for _, item := range inv.Issuances {
		v := inventoryIssuanceJSON{InventoryIssuance: item, Path: inventoryPathView(item.Path)}
		if item.Leaf != nil {
			leaf := inventoryCertificateView(*item.Leaf)
			v.Leaf = &leaf
		}
		if item.Revocation != nil {
			v.Revocation = &inventoryRevocationJSON{InventoryRevocation: *item.Revocation, Scope: inventoryHex(item.Revocation.Scope)}
		}
		out.Inventory.Issuances = append(out.Inventory.Issuances, v)
	}
	for _, c := range inv.CRLs {
		out.Inventory.CRLs = append(out.Inventory.CRLs, inventoryCRLView(c))
	}
	for _, c := range r.CurrentCRLs {
		out.CurrentCRLs = append(out.CurrentCRLs, inventoryCRLStatusJSON{InventoryCRLStatus: c, Scope: inventoryHex(c.Scope), Fingerprint: inventoryHex(c.Fingerprint)})
	}
	for _, client := range r.Clients {
		v := clientDependenciesJSON{ClientDependencies: client}
		for _, d := range client.Observations {
			o := observedDependenciesJSON{ObservedDependencies: d, SelectedPath: inventoryPathView(d.SelectedPath),
				Chain: inventoryCertificateViews(d.Chain), Affected: inventoryHexes(d.Affected)}
			if d.CRL != nil {
				c := inventoryCRLView(*d.CRL)
				o.CRL = &c
			}
			v.Observations = append(v.Observations, o)
		}
		out.Clients = append(out.Clients, v)
	}
	return out
}
