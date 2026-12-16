// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"crypto/sha256"
	"crypto/x509/pkix"
	"encoding/asn1"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

type routeBudget struct {
	certificates  int
	crls          int
	active        map[[32]byte]bool
	seenSLH       bool
	seenComposite bool
}

// ClassifyPathEvidence is an opt-in preflight for a candidate SLH path. It
// must not precede and alter the existing classic or composite validators.
// It reads no network resources and makes no trust decision. MaxBytes,
// MaxDepth and MaxElements apply per DER object;
// MaxCertificates and MaxCRLs bound the entire evidence tree, including
// indirect signer paths. A malformed object returns ErrPathRoute and must
// never cause a fallback to a different verifier.
func ClassifyPathEvidence(anchor []byte, path [][]byte,
	revocation []RevocationSet, options ChainOptions,
) (PathRoute, error) {
	return classifyPathEvidence(anchor, path, revocation, options)
}

// classifyPathEvidence scans all locally supplied certificates and CRLs
// before dispatch. It does not establish trust or verify any signature.
// The selected engine repeats parsing and performs the actual validation.
func classifyPathEvidence(anchor []byte, path [][]byte,
	revocation []RevocationSet, options ChainOptions,
) (PathRoute, error) {
	if len(path) == 0 || options.MaxCertificates < 2 || options.MaxCRLs < 1 ||
		len(revocation) != 0 && len(revocation) != len(path) {
		return 0, ErrPathRoute
	}
	budget := &routeBudget{
		certificates: options.MaxCertificates,
		crls:         options.MaxCRLs,
		active:       make(map[[32]byte]bool),
	}
	if err := scanRoutePath(anchor, path, revocation, options.DERLimits, budget); err != nil {
		return 0, err
	}
	if budget.seenSLH {
		return PathRouteSLH, nil
	}
	if budget.seenComposite {
		return PathRouteComposite, nil
	}
	return PathRouteClassic, nil
}

func scanRoutePath(anchor []byte, path [][]byte,
	revocation []RevocationSet, limits DERLimits,
	budget *routeBudget,
) error {
	if budget == nil || len(path)+1 > budget.certificates ||
		len(revocation) != 0 && len(revocation) != len(path) {
		return ErrPathRoute
	}
	terminal := anchor
	if len(path) != 0 {
		terminal = path[len(path)-1]
	}
	identity := sha256.Sum256(terminal)
	if budget.active[identity] {
		return ErrPathRoute
	}
	budget.active[identity] = true
	defer delete(budget.active, identity)
	route, err := classifyCertificateChain(anchor, path, limits, budget.certificates)
	if err != nil {
		return err
	}
	budget.certificates -= len(path) + 1
	if route == PathRouteSLH {
		budget.seenSLH = true
	} else if route == PathRouteComposite {
		budget.seenComposite = true
	}
	for _, set := range revocation {
		for _, proof := range set.Proofs {
			var complete, delta []byte
			var signer *CRLSignerPath
			switch item := proof.(type) {
			case DirectCRLProof:
				complete, delta = item.CompleteDER, item.DeltaDER
			case *DirectCRLProof:
				if item == nil {
					return ErrPathRoute
				}
				complete, delta = item.CompleteDER, item.DeltaDER
			case IndirectCRLProof:
				complete, delta = item.CompleteDER, item.DeltaDER
				signer = &item.Signer
			case *IndirectCRLProof:
				if item == nil {
					return ErrPathRoute
				}
				complete, delta = item.CompleteDER, item.DeltaDER
				signer = &item.Signer
			default:
				return ErrPathRoute
			}
			if len(complete) == 0 || budget.crls < 1 {
				return ErrPathRoute
			}
			budget.crls--
			if err := scanRouteCRL(complete, limits, budget); err != nil {
				return err
			}
			if len(delta) != 0 {
				if budget.crls < 1 {
					return ErrPathRoute
				}
				budget.crls--
				if err := scanRouteCRL(delta, limits, budget); err != nil {
					return err
				}
			}
			if signer != nil {
				if err := scanRoutePath(anchor, signer.Certificates,
					signer.Revocation, limits, budget); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func scanRouteCRL(encoded []byte, limits DERLimits, budget *routeBudget) error {
	if validateDER(encoded, limits) != nil {
		return ErrPathRoute
	}
	var envelope struct {
		TBS       asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}
	rest, err := asn1.Unmarshal(encoded, &envelope)
	if err != nil || len(rest) != 0 || envelope.TBS.Class != asn1.ClassUniversal ||
		envelope.TBS.Tag != asn1.TagSequence || envelope.Signature.BitLength == 0 {
		return ErrPathRoute
	}
	oid := envelope.Algorithm.Algorithm
	innerOID, err := routeCRLInnerAlgorithm(envelope.TBS.Bytes)
	if err != nil {
		return ErrPathRoute
	}
	for _, current := range []asn1.ObjectIdentifier{oid, innerOID} {
		if IsRFC10073OID(current) {
			budget.seenComposite = true
		}
		if _, err := slhdsa.ProfileByOID(current); err == nil {
			budget.seenSLH = true
		}
	}
	return nil
}

func routeCRLInnerAlgorithm(tbs []byte) (asn1.ObjectIdentifier, error) {
	var field asn1.RawValue
	rest, err := asn1.Unmarshal(tbs, &field)
	if err != nil {
		return nil, ErrPathRoute
	}
	if field.Class == asn1.ClassUniversal && field.Tag == asn1.TagInteger {
		rest, err = asn1.Unmarshal(rest, &field)
		if err != nil {
			return nil, ErrPathRoute
		}
	}
	if field.Class != asn1.ClassUniversal || field.Tag != asn1.TagSequence {
		return nil, ErrPathRoute
	}
	var algorithm pkix.AlgorithmIdentifier
	if tail, err := asn1.Unmarshal(field.FullBytes, &algorithm); err != nil || len(tail) != 0 {
		return nil, ErrPathRoute
	}
	return algorithm.Algorithm, nil
}
