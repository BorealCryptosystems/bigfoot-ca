package composite

import (
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

// ValidateTrustAnchor checks a composite root's DER, self-signature, CA
// constraints, key usages and validity at now. It does not grant trust; the
// caller must independently choose this root as an anchor.
func ValidateTrustAnchor(anchorDER []byte, now time.Time, limits DERLimits) (*Certificate, error) {
	if !mldsa.Supported {
		return nil, capability.ToolchainUnavailable()
	}
	if now.IsZero() || limits.check(len(anchorDER)) != nil {
		return nil, ErrChain
	}
	certificate, err := ParseCertificate(anchorDER, limits)
	if err != nil {
		return nil, ErrChain
	}
	view, err := readPathCertificate(certificate, limits)
	if err != nil || !view.validAt(now) || !view.isCA ||
		!view.keyUsagePresent || !view.canSignCert ||
		!pathDNEqual(view.subject, view.issuer) ||
		certificate.VerifySignature(certificate.SubjectPublicKey()) != nil {
		return nil, ErrChain
	}
	return certificate, nil
}
