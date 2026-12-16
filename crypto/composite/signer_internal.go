package composite

// compositeSigner is the narrow contract used by the existing DER builders.
// PrivateKey and KMSSigner both satisfy it without exposing component keys.
type compositeSigner interface {
	Profile() Profile
	PublicKey() (*PublicKey, error)
	Sign(message, context []byte) ([]byte, error)
}

func privateSigner(key *PrivateKey) compositeSigner {
	if key == nil {
		return nil
	}
	return key
}
