// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"crypto/x509"
	"encoding/asn1"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc"
)

// CheckExternallyVerifiedMTCLeafPath applies name, usage, and certificate
// policy constraints to an MTC leaf whose proof signature was verified by
// the caller. The CA chain, ordered CA first and root last, must already have
// passed crypto/x509.Verify. This function never verifies or substitutes the
// MTC proof and never treats a proof verdict as application authorization.
func CheckExternallyVerifiedMTCLeafPath(leaf *x509.Certificate,
	verifiedCAChain []*x509.Certificate, options ChainOptions,
) error {
	return checkExternallyVerifiedMTCLeafPath(leaf, verifiedCAChain, options, false)
}

// CheckExternallyVerifiedMTCLeafPathForLifecycle validates an old MTC leaf
// for renewal or rekey. Only the leaf's expiry check is deferred to the
// provisioner; the CA path is validated at options.Time. A successful path
// check does not authorize renewal or establish possession of the old key.
func CheckExternallyVerifiedMTCLeafPathForLifecycle(leaf *x509.Certificate,
	verifiedCAChain []*x509.Certificate, options ChainOptions,
) error {
	return checkExternallyVerifiedMTCLeafPath(leaf, verifiedCAChain, options, true)
}

func checkExternallyVerifiedMTCLeafPath(leaf *x509.Certificate,
	verifiedCAChain []*x509.Certificate, options ChainOptions,
	allowExpiredLeaf bool,
) error {
	if leaf == nil || len(verifiedCAChain) == 0 ||
		options.MaxNameWork <= 0 || options.MaxPolicyWork <= 0 ||
		options.DERLimits.MaxBytes <= 0 ||
		options.DERLimits.MaxDepth <= 0 ||
		options.DERLimits.MaxElements <= 0 {
		return ErrChain
	}
	ordered := make([]*x509.Certificate, 0, len(verifiedCAChain)+1)
	for i := len(verifiedCAChain) - 1; i >= 0; i-- {
		ordered = append(ordered, verifiedCAChain[i])
	}
	ordered = append(ordered, leaf)
	views := make([]pathCertificate, 0, len(ordered))
	for i, certificate := range ordered {
		if len(certificate.Raw) > options.DERLimits.MaxBytes {
			return ErrChain
		}
		extensions := make([]DERExtension, 0, len(certificate.Extensions))
		for _, extension := range certificate.Extensions {
			// The caller verified this exact critical extension on the MTC CA.
			if i == len(ordered)-2 && extension.Id.Equal(mtc.CertificationAuthoritySHA256OID()) {
				continue
			}
			oid, err := asn1.Marshal(extension.Id)
			if err != nil {
				return ErrChain
			}
			extensions = append(extensions, DERExtension{
				OID: oid, Critical: extension.Critical,
				Value: extension.Value,
			})
		}
		signed := pathSignedCertificate{
			classical: certificate, subjectKey: certificate.PublicKey,
			extensions: extensions,
		}
		view, err := readPathCertificate(signed, options.DERLimits)
		if err != nil || options.Time.Before(view.notBefore) ||
			(options.Time.After(view.notAfter) &&
				(!allowExpiredLeaf || i != len(ordered)-1)) {
			return ErrChain
		}
		views = append(views, view)
	}
	usageOID, ok := extendedUsageOID(options.Purpose)
	if !ok {
		return ErrChain
	}
	work := options.MaxNameWork
	for i, view := range views {
		if i < len(views)-1 && (!view.isCA || !view.canSignCert ||
			!view.allowsPurpose(usageOID)) {
			return ErrChain
		}
		if i == 0 {
			continue
		}
		for ancestor := 0; ancestor < i; ancestor++ {
			if !views[ancestor].permitsNames(view, &work) {
				return ErrChain
			}
		}
	}
	if views[len(views)-1].isCA ||
		!views[len(views)-1].allowsPurpose(usageOID) {
		return ErrChain
	}
	return verifyPathPolicies(views, options)
}
