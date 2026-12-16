package composite

import (
	"crypto/x509"
	"errors"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

// ErrChain means that a certificate path or its revocation evidence cannot be
// accepted under the supplied trust anchor and policy.
var ErrChain = errors.New("invalid composite certificate chain")

// ChainOptions supplies policy inputs to both chain verifiers. MaxCertificates
// counts the anchor in VerifyChain and all parsed certificates, including
// repeated anchors in signer paths, in VerifyChainWithRevocation. MaxCRLs
// counts all complete and delta CRLs. An empty PolicyOIDs list
// means any certificate policy is acceptable, subject to constraints in the
// signed path. A nonempty PolicyOIDs list requires an explicit matching policy.
// MaxNameWork bounds name/subtree comparisons across the path; exhaustion
// rejects the path. The three policy flags default to false.
type ChainOptions struct {
	Time                  time.Time
	Purpose               x509.ExtKeyUsage
	DERLimits             DERLimits
	MaxCertificates       int
	MaxCRLs               int
	PolicyOIDs            []x509.OID
	RequireExplicitPolicy bool
	InhibitPolicyMapping  bool
	InhibitAnyPolicy      bool
	MaxPolicyWork         int
	MaxNameWork           int
}

// VerifyChain checks a caller-trusted anchor, an ordered path from its child
// to the target, and one complete, direct CRL per path certificate. It does not
// discover anchors or fetch CRLs. A successful result includes the anchor.
func VerifyChain(anchorDER []byte, pathDER, crlDER [][]byte, options ChainOptions) ([]*Certificate, error) {
	if !mldsa.Supported {
		return nil, capability.ToolchainUnavailable()
	}
	if len(crlDER) != len(pathDER) || len(crlDER) > options.MaxCRLs {
		return nil, ErrChain
	}
	return verifyChainCore(anchorDER, pathDER, options, pathEndEntity, func(
		i int, certificates []*Certificate, views []pathCertificate,
	) error {
		if !views[i].directCRLCompatible {
			return ErrChain
		}
		return checkDirectCRL(crlDER[i-1], views[i], views[i-1], certificates[i-1], options)
	})
}

type pathTerminalRole uint8

const (
	pathEndEntity pathTerminalRole = iota
	pathCRLSigner
	pathIssuer
	pathRenewal
)

// verifyChainCore owns path construction and shared policy checks. Each
// caller supplies its own revocation proof evaluator for every non-anchor
// certificate, including a separate CRL signer path when required.
func verifyChainCore(anchorDER []byte, pathDER [][]byte, options ChainOptions,
	role pathTerminalRole, checkRevocation func(int, []*Certificate, []pathCertificate) error,
) ([]*Certificate, error) {
	if !mldsa.Supported {
		return nil, capability.ToolchainUnavailable()
	}
	if checkRevocation == nil {
		return nil, ErrChain
	}
	path, err := verifyPathCore(anchorDER, pathDER, options, role, false,
		func(i int, values []pathSignedCertificate, views []pathCertificate) error {
			certificates := make([]*Certificate, len(values))
			for index, value := range values {
				certificates[index] = value.composite
			}
			return checkRevocation(i, certificates, views)
		})
	if err != nil {
		return nil, err
	}
	certificates := make([]*Certificate, len(path))
	for i, certificate := range path {
		certificates[i] = certificate.composite
	}
	return certificates, nil
}

func viewsProfile(views []pathCertificate, current Profile) Profile {
	if len(views) == 0 {
		return current
	}
	return views[0].profile
}
