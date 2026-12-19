// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"crypto/x509"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

// GenericSource is the certificate's locally reconstructed subtree. Its root
// is not trusted until matched to an independently authenticated landmark or
// a quorum-signed checkpoint through verified consistency proofs.
type GenericSource struct {
	Leaf      *x509.Certificate
	LogNumber uint16
	Index     uint64
	Interval  merkle.Interval
	Root      merkle.Hash
}

// ParseGenericSource checks MTC structure, certificate path, name, usage and
// current revocation before a verifier follows certificate-supplied LDP URIs.
// It does not authenticate the source subtree and cannot accept a certificate
// by itself.
func ParseGenericSource(der []byte, policy GenericTrust) (
	GenericSource, error,
) {
	if err := policy.Validate(); err != nil {
		return GenericSource{}, err
	}
	parsed, err := parse(der, policy.Certificate.Limits)
	if err != nil || parsed.LogNumber != policy.Certificate.LogNumber {
		return GenericSource{}, ErrCertificate
	}
	if err := verifyCertificateBasics(parsed, policy.Certificate, false); err != nil {
		return GenericSource{}, err
	}
	root, err := merkle.EvaluateInclusion(parsed.Proof.Subtree.Start,
		parsed.Proof.Subtree.End, parsed.Index,
		merkle.LeafHash(parsed.Entry), parsed.Proof.Inclusion)
	if err != nil {
		return GenericSource{}, ErrCertificate
	}
	return GenericSource{
		Leaf: parsed.Certificate, LogNumber: parsed.LogNumber,
		Index: parsed.Index, Interval: parsed.Proof.Subtree, Root: root,
	}, nil
}
