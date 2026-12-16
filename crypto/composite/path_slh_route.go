// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

// ErrPathRoute reports an invalid or unclassifiable local path. It is a
// routing error, not a certificate validation or trust decision.
var ErrPathRoute = errors.New("invalid certificate chain route")

// PathRoute names the verifier selected from a bounded local evidence tree.
// Its zero value is invalid; callers must also check the returned error.
type PathRoute uint8

const (
	// PathRouteInvalid is never a verifier selection.
	PathRouteInvalid PathRoute = iota
	// PathRouteClassic retains the inherited Step-CA/Go X.509 route.
	PathRouteClassic
	// PathRouteComposite requires the homogeneous composite verifier.
	PathRouteComposite
	// PathRouteSLH requires SLH verification, including mixed classical keys.
	PathRouteSLH
)

// classifyCertificateChain is only a bounded routing preflight. The selected
// validator must parse and verify every signed object again. The public
// classifier also scans the complete local CRL evidence tree.
func classifyCertificateChain(anchor []byte, path [][]byte,
	limits DERLimits, maxCertificates int,
) (PathRoute, error) {
	if limits.MaxBytes <= 0 || limits.MaxDepth <= 0 ||
		limits.MaxElements <= 0 || maxCertificates < 1 ||
		len(path) >= maxCertificates {
		return 0, ErrPathRoute
	}
	hasSLH := false
	hasComposite := false
	for index := 0; index <= len(path); index++ {
		encoded := anchor
		if index > 0 {
			encoded = path[index-1]
		}
		if validateDER(encoded, limits) != nil {
			return 0, ErrPathRoute
		}
		var envelope struct {
			TBS       asn1.RawValue
			Algorithm pkix.AlgorithmIdentifier
			Signature asn1.BitString
		}
		if rest, err := asn1.Unmarshal(encoded, &envelope); err != nil || len(rest) != 0 {
			return 0, ErrPathRoute
		}
		fields, err := splitSequence(envelope.TBS.FullBytes)
		if err != nil || len(fields) == 0 {
			return 0, ErrPathRoute
		}
		start := 0
		if fields[0].tag == 0xa0 {
			start = 1
		}
		// TBSCertificate has serial, signature, issuer, validity, subject
		// and SubjectPublicKeyInfo after its optional version field.
		if len(fields) <= start+5 || fields[start+5].tag != 0x30 {
			return 0, ErrPathRoute
		}
		innerOID, err := routeCertificateInnerAlgorithm(envelope.TBS.Bytes)
		if err != nil {
			return 0, ErrPathRoute
		}
		var subject struct {
			Algorithm pkix.AlgorithmIdentifier
			Key       asn1.BitString
		}
		if rest, err := asn1.Unmarshal(fields[start+5].full, &subject); err != nil || len(rest) != 0 {
			return 0, ErrPathRoute
		}
		for _, oid := range []asn1.ObjectIdentifier{
			envelope.Algorithm.Algorithm,
			innerOID,
			subject.Algorithm.Algorithm,
		} {
			if IsRFC10073OID(oid) {
				hasComposite = true
			}
			if _, err := slhdsa.ProfileByOID(oid); err == nil {
				hasSLH = true
			}
		}
	}
	if hasSLH {
		return PathRouteSLH, nil
	}
	if hasComposite {
		return PathRouteComposite, nil
	}
	return PathRouteClassic, nil
}

func routeCertificateInnerAlgorithm(tbs []byte) (asn1.ObjectIdentifier, error) {
	var field asn1.RawValue
	rest, err := asn1.Unmarshal(tbs, &field)
	if err != nil {
		return nil, ErrPathRoute
	}
	if field.Class == asn1.ClassContextSpecific && field.Tag == 0 {
		rest, err = asn1.Unmarshal(rest, &field)
		if err != nil {
			return nil, ErrPathRoute
		}
	}
	if field.Class != asn1.ClassUniversal || field.Tag != asn1.TagInteger {
		return nil, ErrPathRoute
	}
	rest, err = asn1.Unmarshal(rest, &field)
	if err != nil || field.Class != asn1.ClassUniversal || field.Tag != asn1.TagSequence {
		return nil, ErrPathRoute
	}
	var algorithm pkix.AlgorithmIdentifier
	if tail, err := asn1.Unmarshal(field.FullBytes, &algorithm); err != nil || len(tail) != 0 {
		return nil, ErrPathRoute
	}
	return algorithm.Algorithm, nil
}
