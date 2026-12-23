// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

// parseIssuanceNode separates the SPKI and the outer signature. It is used
// only by KEM paths, so a KEM can never become a TLS authentication key.
func parseIssuanceNode(raw []byte, limits DERLimits, leaf bool) (pathSignedCertificate, error) {
	var node pathSignedCertificate
	if validateDER(raw, limits) != nil {
		return node, ErrChain
	}
	cert, err := x509.ParseCertificate(raw)
	if err != nil {
		return node, ErrChain
	}
	parts, err := splitSequence(raw)
	if err != nil || len(parts) != 3 || !bytes.Equal(cert.RawTBSCertificate, parts[0].full) {
		return node, ErrChain
	}
	tbs, err := splitSequence(parts[0].full)
	if err != nil || len(tbs) < 7 || tbs[0].tag != 0xa0 || !bytes.Equal(tbs[2].full, parts[1].full) ||
		!bytes.Equal(tbs[6].full, cert.RawSubjectPublicKeyInfo) || validateCertificateTail(tbs[7:]) != nil {
		return node, ErrChain
	}
	signature, err := parseAlignedBits(parts[2])
	if err != nil || !bytes.Equal(signature, cert.Signature) {
		return node, ErrChain
	}
	node.extensions, err = parseCertificateExtensions(tbs[7:])
	if err != nil {
		return node, ErrChain
	}
	if leaf {
		key, err := mlkem.ParseSPKI(cert.RawSubjectPublicKeyInfo)
		if err != nil || cert.IsCA || !validKEMKeyUsage(cert) {
			return node, ErrChain
		}
		node.subjectKey = key
	} else if key, err := ParseSubjectPublicKeyInfo(cert.RawSubjectPublicKeyInfo, limits); err == nil {
		node.subjectKey = key.Key()
	} else if key, err := slhdsa.ParseSPKI(cert.RawSubjectPublicKeyInfo); err == nil {
		node.subjectKey = key
	} else if cert.PublicKey != nil {
		node.subjectKey = cert.PublicKey
	} else {
		return node, ErrChain
	}
	var alg pkix.AlgorithmIdentifier
	rest, err := asn1.Unmarshal(parts[1].full, &alg)
	if err != nil || len(rest) != 0 {
		return node, ErrChain
	}
	if IsRFC10073OID(alg.Algorithm) {
		node.issuerSignature, err = parseSignedDER(raw, limits)
		if err != nil {
			return node, ErrChain
		}
	} else if profile, err := slhdsa.ProfileByOID(alg.Algorithm); err == nil {
		exact, err := slhAlgorithmDER(profile)
		if err != nil || !bytes.Equal(exact, parts[1].full) || len(signature) != profile.SignatureSize() {
			return node, ErrChain
		}
		node.slh = &pathSLHSignedCertificate{metadata: cert, subjectKey: node.subjectKey, subjectSPKI: cert.RawSubjectPublicKeyInfo, signatureProfile: profile, signature: signature}
		return node, nil
	} else if cert.SignatureAlgorithm == x509.UnknownSignatureAlgorithm {
		return node, ErrChain
	}
	node.classical = cert
	return node, nil
}

func kemLimits() DERLimits {
	return DERLimits{MaxBytes: MaxTransportChainDERBytes, MaxDepth: 32, MaxElements: 10000}
}

// CheckKEMIssuer verifies the original leaf DER and its direct issuer.
// It does not establish trust in the issuer or check revocation.
func CheckKEMIssuer(leaf, issuer *x509.Certificate) error {
	if leaf == nil || issuer == nil {
		return ErrChain
	}
	limits := kemLimits()
	child, err := parseIssuanceNode(leaf.Raw, limits, true)
	if err != nil {
		return ErrChain
	}
	parent, err := parseIssuanceNode(issuer.Raw, limits, false)
	if err != nil {
		return ErrChain
	}
	a, err := readPathCertificate(child, limits)
	if err != nil {
		return ErrChain
	}
	b, err := readPathCertificate(parent, limits)
	if err != nil || !b.isCA || b.keyUsagePresent && !b.canSignCert || b.pqcSubject && !b.keyUsagePresent ||
		!pathDNEqual(a.issuer, b.subject) || !a.issuerKeyMatches(b) {
		return ErrChain
	}
	return child.verifySignature(parent)
}

// VerifyKEMIssuerChain verifies a leaf-first CA path before reserving a
// serial. Only a root supplied by the operator can end the path.
func VerifyKEMIssuerChain(chain [][]byte, roots []*x509.Certificate, now time.Time) ([]byte, error) {
	if len(chain) == 0 || CheckTransportChain(chain) != nil || len(roots) == 0 || len(roots) > MaxTransportCertificates {
		return nil, ErrChain
	}
	path := make([][]byte, len(chain))
	seen := make(map[string]bool)
	for i, c := range chain {
		if seen[string(c)] {
			return nil, ErrChain
		}
		seen[string(c)] = true
		path[len(path)-1-i] = c
	}
	options := ChainOptions{Time: now, Purpose: x509.ExtKeyUsageAny, DERLimits: kemLimits(), MaxCertificates: MaxTransportCertificates,
		MaxCRLs: MaxTransportCertificates, MaxPolicyWork: 10000, MaxNameWork: 10000}
	for _, root := range roots {
		if root == nil || len(root.Raw) == 0 || len(root.Raw) > MaxTransportChainDERBytes {
			continue
		}
		remaining := path
		if bytes.Equal(root.Raw, path[0]) {
			remaining = path[1:]
		} else if seen[string(root.Raw)] {
			continue
		}
		if _, err := verifyPathCore(root.Raw, remaining, options, pathKEMIssuer, true, func(int, []pathSignedCertificate, []pathCertificate) error { return nil }); err == nil {
			return bytes.Clone(root.Raw), nil
		}
	}
	return nil, ErrChain
}

// VerifyKEMChain checks an ordered leaf-first response against locally
// supplied roots. A response root never establishes trust. Revocation and
// order identity are separate checks at the application boundary.
func VerifyKEMChain(chain, roots []*x509.Certificate, now time.Time) error {
	return verifyKEMPath(chain, roots, now, func(int, []pathSignedCertificate, []pathCertificate) error { return nil })
}

func verifyKEMPath(chain, roots []*x509.Certificate, now time.Time,
	check func(int, []pathSignedCertificate, []pathCertificate) error,
) error {
	if len(chain) == 0 || len(chain) > MaxTransportCertificates || len(roots) == 0 ||
		len(roots) > MaxTransportCertificates || now.IsZero() {
		return ErrChain
	}
	seen := make(map[string]bool)
	total := 0
	path := make([][]byte, 0, len(chain))
	for i := len(chain) - 1; i >= 0; i-- {
		item := chain[i]
		if item == nil || len(item.Raw) == 0 || len(item.Raw) > MaxTransportChainDERBytes-total || seen[string(item.Raw)] {
			return ErrChain
		}
		total += len(item.Raw)
		seen[string(item.Raw)] = true
		path = append(path, item.Raw)
	}
	leaf, _, err := ParseKEMSubjectCertificate(chain[0].Raw, kemLimits())
	if err != nil || len(leaf.UnknownExtKeyUsage) != 0 || len(leaf.ExtKeyUsage) > 16 {
		return ErrChain
	}
	purposes := leaf.ExtKeyUsage
	if len(purposes) == 0 {
		// No application purpose is implied by a pure encapsulation key.
		// Check that issuer constraints have a common permitted usage.
		purposes = []x509.ExtKeyUsage{x509.ExtKeyUsageAny}
	}
	for _, root := range roots {
		if root == nil || len(root.Raw) == 0 || len(root.Raw) > MaxTransportChainDERBytes {
			continue
		}
		remaining := path
		if bytes.Equal(path[0], root.Raw) {
			remaining = path[1:]
		} else if seen[string(root.Raw)] {
			continue
		}
		if len(remaining) == 0 {
			continue
		}
		valid := true
		for _, purpose := range purposes {
			options := ChainOptions{Time: now, Purpose: purpose, DERLimits: kemLimits(), MaxCertificates: MaxTransportCertificates,
				MaxCRLs: MaxTransportCertificates, MaxPolicyWork: 10000, MaxNameWork: 10000}
			if _, err := verifyPathCore(root.Raw, remaining, options, pathKEM, true, check); err != nil {
				valid = false
				break
			}
		}
		if valid {
			return nil
		}
	}
	return ErrChain
}
