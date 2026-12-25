// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package acme

import (
	"crypto/x509"
	"net/netip"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/wire"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"
)

// ReplacementOverlapAllowed reports the explicit provisioner opt-in. Orders
// remember it separately so a subsequent relaxation cannot widen their scope.
func ReplacementOverlapAllowed(p Provisioner) bool {
	ap, ok := p.(*provisioner.ACME)
	return ok && ap != nil && ap.ReplacementIdentifierPolicy == "overlap"
}

func replacementDNS(value string) string {
	name, wildcard := strings.CutPrefix(value, "*.")
	name, err := x509util.SanitizeName(name)
	if err != nil {
		return ""
	}
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if name == "" || len(name) > 253 || strings.ContainsAny(name, "*:") {
		return ""
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 {
			return ""
		}
	}
	if wildcard {
		return "*." + name
	}
	return name
}

// ValidOrderIdentifiers reports whether the complete typed set is unambiguous.
// PoP is an instruction, never an identity that can authorize a replacement.
func ValidOrderIdentifiers(ids []Identifier) bool {
	_, ok := replacementSet(ids)
	return ok
}

// The PoP marker is a protocol instruction, never evidence of continuity.
// Keep the complete typed Wire identifier, not just its URI projection.
func replacementSet(ids []Identifier) (map[Identifier]bool, bool) {
	if len(ids) == 0 || len(ids) > MaxOrderIdentifiers {
		return nil, false
	}
	set := make(map[Identifier]bool, len(ids))
	var pop, user, device bool
	var person wire.UserID
	var client wire.DeviceID
	for _, id := range ids {
		switch id.Type {
		case PoP:
			if pop || id.Value != "" {
				return nil, false
			}
			pop = true
			continue
		case DNS:
			id.Value = replacementDNS(id.Value)
		case IP:
			ip, err := netip.ParseAddr(id.Value)
			if err != nil || ip.Zone() != "" {
				return nil, false
			}
			id.Value = ip.Unmap().String()
		case PermanentIdentifier:
			if len(ids) != 1 {
				return nil, false
			}
		case WireUser:
			v, err := wire.ParseUserID(id.Value)
			if err != nil || user {
				return nil, false
			}
			person = v
			user = true
		case WireDevice:
			v, err := wire.ParseDeviceID(id.Value)
			if err != nil || device {
				return nil, false
			}
			if _, err = wire.ParseClientID(v.ClientID); err != nil {
				return nil, false
			}
			client = v
			device = true
		default:
			return nil, false
		}
		if id.Value == "" || set[id] {
			return nil, false
		}
		set[id] = true
	}
	if user && (person.Name != client.Name || person.Domain != client.Domain || person.Handle != client.Handle || pop) {
		return nil, false
	}
	return set, len(set) > 0 && user == device
}

func corroboratesReplacement(prior *Order, leaf *x509.Certificate) bool {
	// Reuse the issued-leaf verifier for unknown GeneralNames, application
	// identities, subject constraints and multiplicity of all signed SANs.
	previous := *prior
	previous.Identifiers = make([]Identifier, 0, len(prior.Identifiers))
	for _, id := range prior.Identifiers {
		if id.Type == PoP {
			continue
		}
		if id.Type == DNS {
			id.Value = replacementDNS(id.Value)
		}
		previous.Identifiers = append(previous.Identifiers, id)
	}
	cert := *leaf
	cert.DNSNames = make([]string, len(leaf.DNSNames))
	for i, name := range leaf.DNSNames {
		if cert.DNSNames[i] = replacementDNS(name); cert.DNSNames[i] == "" {
			return false
		}
	}
	for _, u := range cert.URIs {
		if u == nil || !u.IsAbs() {
			return false
		}
	}
	projection := &x509.CertificateRequest{
		DNSNames:    cert.DNSNames,
		IPAddresses: cert.IPAddresses,
		URIs:        cert.URIs,
	}
	if previous.Identifiers[0].Type == PermanentIdentifier {
		projection.Subject = cert.Subject
	}
	return ValidateIssuedOrderIdentifiers(&previous, &cert, projection) == nil
}

// ReplacementLink checks both complete sets against the original issued
// certificate. The caller must also bind the account, provisioner, reservation,
// per-name authorizations and new CSR before using this link for a decision.
func ReplacementLink(prior *Order, leaf *x509.Certificate, requested []Identifier, allowOverlap bool) (decision.Link, bool) {
	if prior == nil || leaf == nil {
		return 0, false
	}
	before, ok := replacementSet(prior.Identifiers)
	if !ok || !corroboratesReplacement(prior, leaf) {
		return 0, false
	}
	after, ok := replacementSet(requested)
	if !ok {
		return 0, false
	}
	common := 0
	for id := range after {
		if before[id] {
			common++
		}
	}
	if common == len(before) && common == len(after) {
		return decision.Exact, true
	}
	if allowOverlap && common > 0 {
		return decision.Overlap, true
	}
	return 0, false
}
