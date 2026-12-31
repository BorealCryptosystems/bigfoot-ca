package localkey

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

var (
	privateLimits = composite.DERLimits{MaxBytes: maxCipherBytes - 1, MaxDepth: 8, MaxElements: 32}
	publicLimits  = composite.DERLimits{MaxBytes: 4096, MaxDepth: 8, MaxElements: 32}
)

// Signer owns one decrypted composite key in process memory. The caller owns
// the password and the file. Go does not guarantee erasure of key copies.
type Signer struct {
	key     *composite.PrivateKey
	public  *composite.PublicKey
	profile composite.Profile
}

// MarshalEncrypted returns the canonical encrypted PKCS#8 PEM for an
// in-memory replacement key. It never writes or copies a key file. The
// caller owns the ciphertext and the supplied password and must protect both.
func MarshalEncrypted(key *composite.PrivateKey, password []byte) ([]byte, error) {
	if len(password) == 0 {
		return nil, ErrPassword
	}
	der, err := composite.MarshalPKCS8PrivateKey(key, privateLimits)
	if err != nil {
		return nil, err
	}
	defer clear(der)
	block, err := pemutil.EncryptPKCS8PrivateKey(rand.Reader, der, password, x509.PEMCipherAES256)
	if err != nil {
		return nil, fmt.Errorf("encrypt composite key: %w", err)
	}
	encoded := pem.EncodeToMemory(block)
	if _, err := encryptedBlock(encoded); err != nil {
		return nil, fmt.Errorf("encrypted composite key output: %w", err)
	}
	return encoded, nil
}

// ParseEncrypted reads a canonical encrypted PKCS#8 PEM owned by a local
// command. It derives the identity from the key. CA activation must instead
// use OpenEncrypted to require an independently configured profile and SPKI.
func ParseEncrypted(input, password []byte) (*Signer, error) {
	if !mldsa.Supported {
		return nil, capability.ToolchainUnavailable()
	}
	if len(password) == 0 {
		return nil, ErrPassword
	}
	block, err := encryptedBlock(input)
	if err != nil {
		return nil, err
	}
	der, err := pemutil.DecryptPKCS8PrivateKey(block.Bytes, password)
	if err != nil {
		return nil, ErrSecretOrKey
	}
	defer clear(der)
	key, err := composite.ParsePKCS8PrivateKey(der, privateLimits)
	if err != nil {
		return nil, ErrSecretOrKey
	}
	accepted := false
	defer func() {
		if !accepted {
			key.Destroy()
		}
	}()
	canonical, err := composite.MarshalPKCS8PrivateKey(key, privateLimits)
	if err != nil {
		return nil, ErrSecretOrKey
	}
	match := bytes.Equal(der, canonical)
	clear(canonical)
	if !match {
		return nil, ErrSecretOrKey
	}
	public, err := key.PublicKey()
	if err != nil {
		return nil, ErrSecretOrKey
	}
	accepted = true
	return &Signer{key: key, public: public, profile: key.Profile()}, nil
}

// Profile returns the complete RFC 10073 profile of the bound key.
func (signer *Signer) Profile() composite.Profile {
	if signer == nil {
		return 0
	}
	return signer.profile
}

// PublicKey returns the immutable composite verification key.
func (signer *Signer) PublicKey() *composite.PublicKey {
	if signer == nil {
		return nil
	}
	return signer.public
}

// IssuerPublicKey returns the complete local public pair for issuer binding.
func (signer *Signer) IssuerPublicKey() (*composite.PublicKey, error) {
	key := signer.PublicKey()
	if key == nil {
		return nil, composite.ErrKey
	}
	return key, nil
}

// Sign returns a full verified composite signature or no signature at all.
// message is the complete message; context is the application context.
func (signer *Signer) Sign(message, context []byte) ([]byte, error) {
	if signer == nil || signer.key == nil || signer.public == nil {
		return nil, composite.ErrKey
	}
	signature, err := signer.key.Sign(message, context)
	if err != nil {
		return nil, err
	}
	if err := composite.Verify(signer.public, message, signature, context); err != nil {
		return nil, composite.ErrSignature
	}
	return signature, nil
}
