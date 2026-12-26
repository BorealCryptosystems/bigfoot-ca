// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package acme

import (
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"time"

	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

var classicSQLSubjectAltNameOID = asn1.ObjectIdentifier{2, 5, 29, 17}

// validateClassicSQLGeneralNames rejects SAN forms the order-to-leaf check
// cannot account for. It also counts otherName entries so an unrecognized
// otherName cannot be hidden by the parser of known permanent identifiers.
func validateClassicSQLGeneralNames(leaf *x509.Certificate,
	allowPermanentIdentifier bool,
) (int, error) {
	count, otherNames := 0, 0
	for _, extension := range leaf.Extensions {
		if !extension.Id.Equal(classicSQLSubjectAltNameOID) {
			continue
		}
		count++
		if count != 1 {
			return 0, errors.New("duplicate classic SQL SAN extension")
		}
		var sequence asn1.RawValue
		rest, err := asn1.Unmarshal(extension.Value, &sequence)
		if err != nil || len(rest) != 0 || sequence.Class != 0 ||
			sequence.Tag != asn1.TagSequence || !sequence.IsCompound {
			return 0, errors.New("invalid classic SQL SAN extension")
		}
		for remaining := sequence.Bytes; len(remaining) != 0; {
			var name asn1.RawValue
			var err error
			remaining, err = asn1.Unmarshal(remaining, &name)
			if err != nil || name.Class != 2 {
				return 0, errors.New("invalid classic SQL general name")
			}
			switch name.Tag {
			case 2, 6, 7:
				// DNS, URI and IP names are compared below after X.509 parsing.
				if name.IsCompound {
					return 0, errors.New("invalid classic SQL general name")
				}
			case 0:
				if !allowPermanentIdentifier || !name.IsCompound {
					return 0, errors.New("unrequested classic SQL otherName")
				}
				otherNames++
			default:
				return 0, errors.New("unsupported classic SQL general name")
			}
		}
	}
	return otherNames, nil
}

func classicSQLRequestedCSR(result ClassicSQLRecoveredResult) (
	*x509.CertificateRequest, error,
) {
	switch csr := result.CSR.(type) {
	case ClassicX509CSR:
		return x509.ParseCertificateRequest(csr.DER)
	case ClassicMixedCSR, RoutedSignatureCSR:
		request, err := casapi.ParseSignatureRequest(csr.RawDER(), composite.DERLimits{MaxBytes: composite.MaxTransportChainDERBytes, MaxDepth: 32, MaxElements: 10000})
		if err != nil {
			return nil, err
		}
		return request.SignatureProjection()
	case ClassicCompositeCSR:
		request, err := casapi.ParseCompositeRequest(csr.DER,
			csr.Profile, composite.DERLimits{
				MaxBytes: composite.MaxTransportChainDERBytes,
				MaxDepth: 32, MaxElements: 10000,
			})
		if err != nil {
			return nil, err
		}
		parsed, err := request.Composite()
		if err != nil {
			return nil, err
		}
		return parsed.Metadata()
	default:
		return nil, errors.New("unsupported classic SQL CSR")
	}
}

// ValidateClassicSQLIssuedOrder checks the signed leaf against the immutable
// order and signed CSR before any durable processing-to-valid transition.
func ValidateClassicSQLIssuedOrder(order *Order,
	result ClassicSQLRecoveredResult,
) error {
	if order == nil || len(result.ChainDER) == 0 ||
		ValidateClassicSQLRecoveredResult(result) != nil {
		return errors.New("classic SQL order result is invalid")
	}
	leaf, err := x509.ParseCertificate(result.ChainDER[0])
	if err != nil {
		return errors.New("classic SQL leaf is invalid")
	}
	csr, err := classicSQLRequestedCSR(result)
	if err != nil || csr == nil {
		return errors.New("classic SQL CSR is invalid")
	}
	if !order.NotBefore.IsZero() &&
		leaf.NotBefore.Before(order.NotBefore.Add(-time.Second)) ||
		!order.NotAfter.IsZero() &&
			leaf.NotAfter.After(order.NotAfter.Add(time.Second)) ||
		!leaf.NotBefore.Before(leaf.NotAfter) {
		return errors.New("classic SQL leaf validity differs from order")
	}
	return ValidateIssuedOrderIdentifiers(order, leaf, csr)
}
