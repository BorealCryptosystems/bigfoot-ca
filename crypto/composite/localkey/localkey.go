package localkey

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"path/filepath"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

var (
	privateLimits = composite.DERLimits{MaxBytes: maxCipherBytes - 1, MaxDepth: 8, MaxElements: 32}
	publicLimits  = composite.DERLimits{MaxBytes: 4096, MaxDepth: 8, MaxElements: 32}
)

type writeSyncCloser interface {
	Write([]byte) (int, error)
	Sync() error
	Close() error
}

type fileOperations struct {
	create  func(string) (writeSyncCloser, error)
	syncDir func(string) error
}

var nativeFiles = fileOperations{
	create: func(path string) (writeSyncCloser, error) {
		return createPrivate(path)
	},
	syncDir: syncParentDirectory,
}

// Signer owns one decrypted composite key in process memory. The caller owns
// the password and the file. Go does not guarantee erasure of key copies.
type Signer struct {
	key     *composite.PrivateKey
	public  *composite.PublicKey
	profile composite.Profile
}

// CreateEncrypted creates one new encrypted PKCS#8 PEM file and returns its
// composite SPKI DER only after the file and, on Unix, its parent are synced.
// It never overwrites a path. A late error may leave a complete or partial
// encrypted file at path; the caller must inspect it before retrying.
func CreateEncrypted(path string, profile composite.Profile, password []byte) ([]byte, error) {
	return createEncrypted(path, profile, password, nativeFiles)
}

func createEncrypted(path string, profile composite.Profile, password []byte, files fileOperations) ([]byte, error) {
	if len(password) == 0 {
		return nil, ErrPassword
	}
	if path == "" || files.create == nil || files.syncDir == nil {
		return nil, ErrFormat
	}
	key, err := composite.Generate(profile)
	if err != nil {
		return nil, err
	}
	defer key.Destroy()
	public, err := key.PublicKey()
	if err != nil {
		return nil, err
	}
	spki, err := composite.MarshalSubjectPublicKeyInfo(public, publicLimits)
	if err != nil {
		return nil, err
	}
	encoded, err := MarshalEncrypted(key, password)
	if err != nil {
		return nil, err
	}
	defer clear(encoded)
	file, err := files.create(path)
	if err != nil {
		return nil, fmt.Errorf("create composite key %q: %w", path, err)
	}
	n, writeErr := file.Write(encoded)
	if writeErr == nil && n != len(encoded) {
		writeErr = io.ErrShortWrite
	}
	if writeErr == nil {
		writeErr = file.Sync()
	}
	closeErr := file.Close()
	if writeErr != nil {
		return nil, fmt.Errorf("write composite key %q: %w", path, errors.Join(writeErr, closeErr))
	}
	if closeErr != nil {
		return nil, fmt.Errorf("close composite key %q: %w", path, closeErr)
	}
	if err := files.syncDir(filepath.Dir(path)); err != nil {
		return nil, fmt.Errorf("sync composite key parent of %q: %w", path, err)
	}
	return spki, nil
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

// OpenEncrypted loads the encrypted composite key format. profile and expectedSPKI are
// required and checked before use; a wrong password, private key, or identity
// returns the same public error. The caller owns password and must protect it.
func OpenEncrypted(path string, profile composite.Profile, expectedSPKI, password []byte) (*Signer, error) {
	if !mldsa.Supported {
		return nil, capability.ToolchainUnavailable()
	}
	if len(password) == 0 {
		return nil, ErrPassword
	}
	if path == "" {
		return nil, ErrFormat
	}
	expected, err := composite.ParseSubjectPublicKeyInfo(expectedSPKI, publicLimits)
	if err != nil || expected.Profile() != profile {
		return nil, composite.ErrKey
	}
	signer, err := readEncrypted(path, password)
	if err != nil {
		return nil, err
	}
	if signer.profile != profile || !bytes.Equal(signer.public.Bytes(), expected.Key().Bytes()) {
		signer.key.Destroy()
		return nil, ErrSecretOrKey
	}
	return signer, nil
}

// EncryptedPublicKey reads only the public pair for KMS enrollment. No
// private handle is returned or retained after enrollment.
func EncryptedPublicKey(path string, password []byte) (*composite.PublicKey, error) {
	if len(password) == 0 {
		return nil, ErrPassword
	}
	if path == "" {
		return nil, ErrFormat
	}
	signer, err := readEncrypted(path, password)
	if err != nil {
		return nil, err
	}
	defer signer.key.Destroy()
	return signer.public, nil
}

// OpenEncryptedKMS binds an encrypted pair before transferring both signers
// together. The caller owns the returned handle and must close it.
func OpenEncryptedKMS(path string, profile composite.Profile, spki, password []byte) (*composite.KMSSigner, error) {
	signer, err := OpenEncrypted(path, profile, spki, password)
	if err != nil {
		return nil, err
	}
	defer signer.key.Destroy()
	return signer.key.TakeKMSSigner()
}

func readEncrypted(path string, password []byte) (*Signer, error) {
	file, err := openRegular(path)
	if err != nil {
		return nil, fmt.Errorf("open composite key %q: %w", path, err)
	}
	info, statErr := file.Stat()
	if statErr != nil || !info.Mode().IsRegular() {
		closeErr := file.Close()
		return nil, errors.Join(ErrFormat, statErr, closeErr)
	}
	input, readErr := io.ReadAll(io.LimitReader(file, maxPEMBytes+1))
	closeErr := file.Close()
	if readErr != nil || closeErr != nil {
		return nil, fmt.Errorf("read composite key %q: %w", path, errors.Join(readErr, closeErr))
	}
	return ParseEncrypted(input, password)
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
