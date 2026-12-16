package composite

// VerifyChainWithoutRevocation applies the same signature, issuer,
// validity, name, purpose and policy checks as VerifyChain, but leaves
// revocation to the caller. It is intended for Step-CA's renewal-token
// path, which checks leaf revocation in its existing certificate database.
// A success here must not be presented as a revocation-qualified path.
func VerifyChainWithoutRevocation(
	anchorDER []byte,
	pathDER [][]byte,
	options ChainOptions,
) ([]*Certificate, error) {
	return verifyChainCore(anchorDER, pathDER, options, pathEndEntity,
		func(_ int, _ []*Certificate, _ []pathCertificate) error {
			return nil
		})
}
