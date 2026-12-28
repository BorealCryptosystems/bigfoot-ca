// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"bytes"
	"crypto/x509"
	"errors"
	"time"

	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

// HasCompositeParent reports whether a certificate in the active local
// issuing chain was signed by an RFC 10073 key. Such a chain cannot be
// presented by the HTTPS service as a native TLS identity.
func (a *Authority) HasCompositeParent() bool {
	return a != nil && a.compositeParent
}

// RequiresSeparateServiceTLS reports whether the issuing chain needs an
// independent HTTPS identity. Native crypto/x509 cannot verify an issuer
// signed by a composite or SLH-DSA authority, even if its own key is native.
func (a *Authority) RequiresSeparateServiceTLS() bool {
	return a != nil && (a.config != nil && a.config.ServiceTLS != nil || a.HasCompositeParent() || hasNonNativeSignature(a.intermediateX509Certs))
}

func hasNonNativeSignature(chain []*x509.Certificate) bool {
	for _, cert := range chain {
		if cert != nil && cert.SignatureAlgorithm == x509.UnknownSignatureAlgorithm {
			return true
		}
	}
	return false
}

func hasCompositeSignature(chain []*x509.Certificate) bool {
	for _, cert := range chain {
		if cert != nil && composite.HasRFC10073CertificateSignature(cert.Raw) {
			return true
		}
	}
	return false
}

// A parent signature never selects the active issuer key. When the chain
// changes signature family, authenticate the original DER to a configured
// anchor before opening the signing key.
func validateConfiguredParentSignatures(chain []*x509.Certificate, roots []string, profile string) error {
	if len(chain) == 0 || chain[0] == nil || len(chain) > maxCompositeIssuerCertificates {
		return errors.New("invalid signing certificate chain")
	}
	crossProfile := capability.IsMLDSA(profile) && chain[0].SignatureAlgorithm.String() != profile
	if !hasNonNativeSignature(chain) && !hasCompositeSignature(chain) && !crossProfile && !capability.IsMLDSA(chain[0].SignatureAlgorithm.String()) {
		return nil
	}
	members := make([]casapi.X509Certificate, 0, len(chain))
	for _, cert := range chain {
		if cert == nil {
			return errors.New("missing issuing certificate")
		}
		parsed, err := casapi.ParseSigningChainMember(cert.Raw, issuerDERLimits)
		if err != nil {
			return err
		}
		members = append(members, parsed)
	}
	return verifyConfiguredSigningPath(members, roots)
}

func verifyConfiguredSigningPath(chain []casapi.X509Certificate, roots []string) error {
	if len(roots) == 0 || len(roots) > maxCompositeIssuerCertificates || len(chain) == 0 ||
		len(chain) > maxCompositeIssuerCertificates || checkCompositeTransportChain(chain) != nil {
		return errors.New("invalid configured issuer path bounds")
	}
	path := make([][]byte, len(chain))
	for i, member := range chain {
		der := member.RawDER()
		cert, err := x509.ParseCertificate(der)
		if err != nil || cert.KeyUsage&x509.KeyUsageCRLSign == 0 {
			return errors.New("configured CA lacks CRL signing permission")
		}
		path[len(chain)-i-1] = der
	}
	options := composite.ChainOptions{
		Time: time.Now().UTC(), Purpose: x509.ExtKeyUsageAny,
		DERLimits: issuerDERLimits, MaxCertificates: composite.MaxTransportCertificates,
		MaxCRLs: 1, MaxPolicyWork: 10000, MaxNameWork: 10000,
	}
	trusted := false
	count := 0
	for _, name := range roots {
		anchors, err := readCompositeCertificateBundle(name)
		if err != nil {
			return err
		}
		count += len(anchors)
		if count > maxCompositeIssuerCertificates {
			return errors.New("too many signing trust anchors")
		}
		for _, anchor := range anchors {
			der := anchor.RawDER()
			root, err := x509.ParseCertificate(der)
			if err != nil || root.KeyUsage&x509.KeyUsageCRLSign == 0 ||
				composite.ValidateMixedTrustAnchor(der, options.Time, issuerDERLimits) != nil {
				return errors.New("invalid configured signing trust anchor")
			}
			candidate := path
			if bytes.Equal(der, path[0]) {
				candidate = path[1:]
			}
			if _, err := composite.VerifyMixedIssuerChain(der, candidate, options); err == nil {
				trusted = true
			}
		}
	}
	if !trusted {
		return errors.New("issuer has no valid configured root")
	}
	return nil
}
