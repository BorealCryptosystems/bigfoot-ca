//go:build !go1.27

package mldsa

import (
	"crypto"
	"io"
)

// ExpandedPrivateKey is unavailable before Go 1.27.
type ExpandedPrivateKey struct{}

func NewExpandedPrivateKey(Parameters, []byte) (*ExpandedPrivateKey, error) {
	return nil, errNotSupported
}

func (key *ExpandedPrivateKey) Public() crypto.PublicKey {
	return (*PublicKey)(nil)
}

func (key *ExpandedPrivateKey) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errNotSupported
}

func (key *ExpandedPrivateKey) MarshalPKCS8() ([]byte, error) {
	return nil, errNotSupported
}

func (key *ExpandedPrivateKey) Equal(crypto.PrivateKey) bool {
	return false
}
