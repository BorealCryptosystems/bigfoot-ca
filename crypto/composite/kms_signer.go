package composite

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"io"
	"reflect"
	"sync"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/internal/sigprofile"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

var (
	// ErrKMSMLDSAOpen reports that the PQ component could not be opened.
	ErrKMSMLDSAOpen = errors.New("composite ML-DSA KMS component unavailable")
	// ErrKMSTraditionalOpen reports that the traditional component could not be opened.
	ErrKMSTraditionalOpen = errors.New("composite traditional KMS component unavailable")
)

// KMSKeyReference identifies one existing key in the caller's KeyManager.
// Password is borrowed only during opening and is never retained by KMSSigner.
type KMSKeyReference struct {
	Name     string
	Password []byte
}

// KMSSigner signs with two keys opened through one caller-owned KeyManager.
// The manager must remain open while the signer is used.
type KMSSigner struct {
	mu          sync.RWMutex
	profile     Profile
	public      *PublicKey
	pq          crypto.Signer
	traditional crypto.Signer
}

func validKMSReferences(manager apiv1.KeyManager, profile Profile, pq, traditional KMSKeyReference) error {
	if !mldsa.Supported {
		return capability.ToolchainUnavailable()
	}
	if manager == nil || interfaceIsNil(manager) {
		return ErrKey
	}
	// KMS support is qualified per provider and profile. Do not open a
	// provider simply because a new software profile is registered.
	if !sigprofile.PKCS11(int(profile)) {
		return ErrProfile
	}
	if pq.Name == "" || traditional.Name == "" || pq.Name == traditional.Name {
		return ErrKey
	}
	return nil
}

func openKMSComponents(manager apiv1.KeyManager, profile Profile, pq, traditional KMSKeyReference) (crypto.Signer, crypto.Signer, *PublicKey, error) {
	if err := validKMSReferences(manager, profile, pq, traditional); err != nil {
		return nil, nil, nil, err
	}
	pqRequest := kmsSignerRequest(pq)
	pqRequest.SignatureProfile = profileMLDSAName(profile)
	pqSigner, err := manager.CreateSigner(pqRequest)
	if err != nil || signerIsNil(pqSigner) {
		return nil, nil, nil, closeKMSComponents(ErrKMSMLDSAOpen, pqSigner)
	}
	traditionalRequest := kmsSignerRequest(traditional)
	if profile == MLDSA44Ed25519 {
		traditionalRequest.SignatureProfile = "Ed25519"
	}
	traditionalSigner, err := manager.CreateSigner(traditionalRequest)
	if err != nil || signerIsNil(traditionalSigner) {
		return nil, nil, nil, closeKMSComponents(ErrKMSTraditionalOpen, traditionalSigner, pqSigner)
	}
	public, err := publicFromKMSSigners(profile, pqSigner, traditionalSigner)
	if err != nil {
		return nil, nil, nil, closeKMSComponents(err, traditionalSigner, pqSigner)
	}
	return pqSigner, traditionalSigner, public, nil
}

func profileMLDSAName(profile Profile) string {
	switch profile {
	case MLDSA44Ed25519:
		return "ML-DSA-44"
	case MLDSA65P256:
		return "ML-DSA-65"
	case MLDSA87P384:
		return "ML-DSA-87"
	default:
		return ""
	}
}

func signerIsNil(signer crypto.Signer) bool {
	if signer == nil {
		return true
	}
	return interfaceIsNil(signer)
}

func interfaceIsNil(value any) bool {
	v := reflect.ValueOf(value)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Ptr, reflect.Slice:
		return v.IsNil()
	default:
		return false
	}
}

func kmsSignerRequest(key KMSKeyReference) *apiv1.CreateSignerRequest {
	req := &apiv1.CreateSignerRequest{SigningKey: key.Name}
	if len(key.Password) != 0 {
		req.Password = key.Password
	} else {
		req.PasswordPrompter = apiv1.NonInteractivePasswordPrompter
	}
	return req
}

func publicFromKMSSigners(profile Profile, pqSigner, traditionalSigner crypto.Signer) (*PublicKey, error) {
	spec, err := profile.spec()
	if err != nil {
		return nil, err
	}
	pq, ok := pqSigner.Public().(*mldsa.PublicKey)
	if !ok || pq == nil || pq.Parameters() != spec.parameters {
		return nil, ErrKey
	}
	encoded := append([]byte(nil), pq.Bytes()...)
	switch profile {
	case MLDSA44Ed25519:
		traditional, ok := traditionalSigner.Public().(ed25519.PublicKey)
		if !ok || len(traditional) != ed25519.PublicKeySize {
			return nil, ErrKey
		}
		encoded = append(encoded, traditional...)
	case MLDSA65P256, MLDSA87P384:
		traditional, ok := traditionalSigner.Public().(*ecdsa.PublicKey)
		if !ok || traditional == nil || traditional.Curve == nil {
			return nil, ErrKey
		}
		curve := elliptic.P256()
		if profile == MLDSA87P384 {
			curve = elliptic.P384()
		}
		if traditional.Curve != curve {
			return nil, ErrKey
		}
		raw, err := traditional.Bytes()
		if err != nil {
			return nil, ErrKey
		}
		encoded = append(encoded, raw...)
	default:
		return nil, ErrProfile
	}
	return ParsePublicKey(profile, encoded)
}

// EnrollKMSPublicKey returns the SPKI of existing component keys without
// signing. The caller must bind this SPKI to the intended issuer identity.
func EnrollKMSPublicKey(manager apiv1.KeyManager, profile Profile, pq, traditional KMSKeyReference, limits DERLimits) ([]byte, error) {
	left, right, public, err := openKMSComponents(manager, profile, pq, traditional)
	if err != nil {
		return nil, err
	}
	if err := closeKMSComponents(nil, right, left); err != nil {
		return nil, err
	}
	return MarshalSubjectPublicKeyInfo(public, limits)
}

// OpenKMSSigner binds both existing keys to an expected composite SPKI.
// No signing is performed during opening.
func OpenKMSSigner(manager apiv1.KeyManager, profile Profile, pq, traditional KMSKeyReference, expectedSPKI []byte, limits DERLimits) (*KMSSigner, error) {
	if !mldsa.Supported {
		return nil, capability.ToolchainUnavailable()
	}
	if len(expectedSPKI) == 0 {
		return nil, ErrKey
	}
	info, err := ParseSubjectPublicKeyInfo(expectedSPKI, limits)
	if err != nil || info.Profile() != profile {
		return nil, ErrKey
	}
	pqSigner, traditionalSigner, public, err := openKMSComponents(manager, profile, pq, traditional)
	if err != nil {
		return nil, err
	}
	actual, err := MarshalSubjectPublicKeyInfo(public, limits)
	if err != nil || !bytes.Equal(expectedSPKI, actual) {
		return nil, closeKMSComponents(ErrKey, traditionalSigner, pqSigner)
	}
	return &KMSSigner{profile: profile, public: public, pq: pqSigner, traditional: traditionalSigner}, nil
}

func closeKMSComponents(cause error, keys ...crypto.Signer) error {
	for _, key := range keys {
		if closer, ok := key.(io.Closer); ok && !signerIsNil(key) {
			if err := closer.Close(); err != nil {
				cause = errors.Join(cause, errors.New("composite KMS component cleanup failed"))
			}
		}
	}
	return cause
}

// Close waits for in-flight signatures. It never closes the manager, which
// owns shared sessions and must outlive its signers. Each closable handle
// returned by CreateSigner is owned exclusively by this attempt.
func (signer *KMSSigner) Close() error {
	if signer == nil {
		return nil
	}
	signer.mu.Lock()
	defer signer.mu.Unlock()
	err := closeKMSComponents(nil, signer.traditional, signer.pq)
	signer.traditional, signer.pq = nil, nil
	return err
}

func (signer *KMSSigner) Profile() Profile {
	if signer == nil {
		return 0
	}
	return signer.profile
}

func (signer *KMSSigner) PublicKey() (*PublicKey, error) {
	if signer == nil || signer.public == nil {
		return nil, ErrKey
	}
	return signer.public, nil
}

// Sign returns only a fully verified RFC 10073 signature. Neither component
// signature is returned if the other component fails or signs incorrectly.
func (signer *KMSSigner) Sign(message, context []byte) ([]byte, error) {
	if !mldsa.Supported {
		return nil, capability.ToolchainUnavailable()
	}
	if signer == nil {
		return nil, ErrKey
	}
	signer.mu.RLock()
	defer signer.mu.RUnlock()
	if signer.public == nil || signerIsNil(signer.pq) || signerIsNil(signer.traditional) {
		return nil, ErrKey
	}
	spec, err := signer.profile.spec()
	if err != nil {
		return nil, err
	}
	rep, err := representative(spec, message, context)
	if err != nil {
		return nil, err
	}
	pqSignature, err := signer.pq.Sign(rand.Reader, rep, &mldsa.Options{Context: spec.label})
	if err != nil || len(pqSignature) != spec.sigSize {
		return nil, ErrSignature
	}
	if err := mldsa.Verify(signer.public.pq, rep, pqSignature, &mldsa.Options{Context: spec.label}); err != nil {
		return nil, ErrSignature
	}
	var traditionalSignature []byte
	switch signer.profile {
	case MLDSA44Ed25519:
		traditionalSignature, err = signer.traditional.Sign(rand.Reader, rep, crypto.Hash(0))
	case MLDSA65P256:
		digest := sha256.Sum256(rep)
		traditionalSignature, err = signer.traditional.Sign(rand.Reader, digest[:], crypto.SHA256)
	case MLDSA87P384:
		digest := sha512.Sum384(rep)
		traditionalSignature, err = signer.traditional.Sign(rand.Reader, digest[:], crypto.SHA384)
	default:
		return nil, ErrProfile
	}
	if err != nil || len(traditionalSignature) == 0 {
		return nil, ErrSignature
	}
	complete := append(append(make([]byte, 0, len(pqSignature)+len(traditionalSignature)), pqSignature...), traditionalSignature...)
	if err := Verify(signer.public, message, complete, context); err != nil {
		return nil, ErrSignature
	}
	return complete, nil
}
