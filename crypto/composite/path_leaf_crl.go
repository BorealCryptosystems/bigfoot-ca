package composite

import (
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

// VerifyChainWithLeafCRL validates the complete ordered certificate path and
// one complete direct CRL for its leaf. Intermediate revocation is not checked.
// This matches the existing step certificate verify --verify-crl operation.
// A caller requiring revocation for every path certificate must use
// VerifyChainWithRevocation and provide every required proof.
func VerifyChainWithLeafCRL(anchorDER []byte, pathDER [][]byte,
	leafCRLDER []byte, options ChainOptions,
) ([]*Certificate, error) {
	if !mldsa.Supported {
		return nil, capability.ToolchainUnavailable()
	}
	if len(pathDER) == 0 || len(leafCRLDER) == 0 || options.MaxCRLs < 1 {
		return nil, ErrChain
	}
	return verifyChainCore(anchorDER, pathDER, options, pathEndEntity,
		func(i int, certificates []*Certificate, views []pathCertificate) error {
			if i != len(pathDER) {
				return nil
			}
			if !views[i].directCRLCompatible {
				return ErrChain
			}
			return checkDirectCRL(leafCRLDER, views[i], views[i-1],
				certificates[i-1], options)
		})
}
