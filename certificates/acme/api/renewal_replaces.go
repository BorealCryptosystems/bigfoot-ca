// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/wire"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"
)

// validateReplacement checks that a predecessor was issued to this account
// by this provisioner and shares a requested certificate identifier. The DB
// still owns the atomic reservation against a competing replacement order.
func validateReplacement(ctx context.Context, db acme.DB, acc *acme.Account,
	prov acme.Provisioner, requested []acme.Identifier, identifier string,
) (string, error) {
	_, serial, err := acme.ParseARIIdentifier(identifier)
	if err != nil {
		return "", acme.NewError(acme.ErrorMalformedType, "invalid replaces identifier")
	}
	cert, err := db.GetCertificateBySerial(ctx, serial.String())
	if err != nil {
		var acmeErr *acme.Error
		if errors.As(err, &acmeErr) && acmeErr.Status == http.StatusBadRequest {
			return "", acme.NewError(acme.ErrorMalformedType, "replacement certificate unavailable")
		}
		return "", acme.WrapErrorISE(err, "error retrieving replacement certificate")
	}
	if cert == nil || cert.Leaf == nil || cert.AccountID != acc.ID || cert.OrderID == "" {
		return "", acme.NewError(acme.ErrorMalformedType, "replacement certificate unavailable")
	}
	canonical, err := acme.ARIIdentifier(cert.Leaf)
	if err != nil || canonical != identifier {
		return "", acme.NewError(acme.ErrorMalformedType, "replacement certificate unavailable")
	}
	prior, err := db.GetOrder(ctx, cert.OrderID)
	if err != nil {
		return "", acme.WrapErrorISE(err, "error retrieving replacement order")
	}
	if prior == nil || prior.AccountID != acc.ID ||
		prior.ProvisionerID != prov.GetID() || prior.CertificateID != cert.ID ||
		prior.Status != acme.StatusValid ||
		!sharesCertificateIdentifier(cert.Leaf, prior.Identifiers, requested) {
		return "", acme.NewError(acme.ErrorMalformedType, "replacement certificate unavailable")
	}
	return identifier, nil
}

func sharesCertificateIdentifier(leaf *x509.Certificate,
	prior, requested []acme.Identifier,
) bool {
	if leaf == nil {
		return false
	}
	for _, before := range prior {
		for _, after := range requested {
			if sameCertificateIdentifier(before, after) &&
				certificateContainsIdentifier(leaf, before) {
				return true
			}
		}
	}
	return false
}

func sameCertificateIdentifier(before, after acme.Identifier) bool {
	if before.Type != after.Type {
		return false
	}
	switch before.Type {
	case acme.DNS:
		return strings.EqualFold(strings.TrimSuffix(before.Value, "."),
			strings.TrimSuffix(after.Value, "."))
	case acme.IP:
		beforeIP, afterIP := net.ParseIP(before.Value), net.ParseIP(after.Value)
		return beforeIP != nil && afterIP != nil && beforeIP.Equal(afterIP)
	case acme.PermanentIdentifier, acme.WireUser, acme.WireDevice:
		return before.Value != "" && before.Value == after.Value
	default:
		// A PoP marker and unrecognized types are not certificate identifiers.
		return false
	}
}

func certificateContainsIdentifier(leaf *x509.Certificate,
	identifier acme.Identifier,
) bool {
	switch identifier.Type {
	case acme.DNS:
		for _, name := range leaf.DNSNames {
			if strings.EqualFold(strings.TrimSuffix(name, "."),
				strings.TrimSuffix(identifier.Value, ".")) {
				return true
			}
		}
	case acme.IP:
		want := net.ParseIP(identifier.Value)
		if want == nil {
			return false
		}
		for _, address := range leaf.IPAddresses {
			if want.Equal(address) {
				return true
			}
		}
	case acme.PermanentIdentifier:
		sans, err := x509util.ParseSubjectAlternativeNames(leaf)
		if err != nil {
			return false
		}
		for _, permanent := range sans.PermanentIdentifiers {
			if permanent.Identifier == identifier.Value &&
				len(permanent.Assigner) == 0 {
				return true
			}
		}
	case acme.WireUser:
		user, err := wire.ParseUserID(identifier.Value)
		if err != nil {
			return false
		}
		return certificateContainsURI(leaf, user.Handle)
	case acme.WireDevice:
		device, err := wire.ParseDeviceID(identifier.Value)
		if err != nil {
			return false
		}
		return certificateContainsURI(leaf, device.ClientID)
	}
	return false
}

func certificateContainsURI(leaf *x509.Certificate, value string) bool {
	want, err := url.Parse(value)
	if err != nil || want.Scheme == "" {
		return false
	}
	for _, uri := range leaf.URIs {
		if uri != nil && uri.String() == want.String() {
			return true
		}
	}
	return false
}
