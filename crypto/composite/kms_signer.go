package composite

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"io"
	"reflect"
	"strings"
	"sync"

	"github.com/cloudflare/circl/sign/ed448"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/internal/brainpool"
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
	owned       *PrivateKey
}

// A software manager can keep both handles in a single encrypted object.
// Its references can only be opened together, never via CreateSigner.
type pairManager interface {
	EnrollCompositePair(Profile, KMSKeyReference, KMSKeyReference) (*PublicKey, error)
	OpenCompositePair(Profile, KMSKeyReference, KMSKeyReference, []byte) (*KMSSigner, error)
}

func managedReferences(pq, traditional KMSKeyReference) bool {
	return strings.HasPrefix(pq.Name, "softkms:composite=") || strings.HasPrefix(traditional.Name, "softkms:composite=")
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
	_, software := manager.(pairManager)
	if !profile.Available() || (!software && (!sigprofile.PKCS11(int(profile)) || managedReferences(pq, traditional))) {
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
	if profile == MLDSA44Ed25519 || profile == MLDSA65Ed25519 {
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
	spec, err := profile.spec()
	if err != nil {
		return ""
	}
	return spec.parameters.String()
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
	switch traditional := traditionalSigner.Public().(type) {
	case ed25519.PublicKey:
		if spec.kind != tradEd25519 || len(traditional) != ed25519.PublicKeySize {
			return nil, ErrKey
		}
		encoded = append(encoded, traditional...)
	case ed448.PublicKey:
		if spec.kind != tradEd448 || len(traditional) != ed448.PublicKeySize {
			return nil, ErrKey
		}
		encoded = append(encoded, traditional...)
	case *ecdsa.PublicKey:
		if spec.kind != tradECDSA || traditional == nil || traditional.Curve != spec.curve() || traditional.X == nil || traditional.Y == nil {
			return nil, ErrKey
		}
		raw, err := traditional.Bytes()
		if err != nil {
			return nil, ErrKey
		}
		encoded = append(encoded, raw...)
	case *rsa.PublicKey:
		if !spec.validRSA(traditional) {
			return nil, ErrKey
		}
		encoded = append(encoded, x509.MarshalPKCS1PublicKey(traditional)...)
	case *brainpool.PublicKey:
		if spec.kind != tradBrainpool || traditional == nil {
			return nil, ErrKey
		}
		encoded = append(encoded, traditional.Bytes()...)
	default:
		return nil, ErrKey
	}
	return ParsePublicKey(profile, encoded)
}

// EnrollKMSPublicKey returns the SPKI of existing component keys without
// signing. The caller must bind this SPKI to the intended issuer identity.
func EnrollKMSPublicKey(manager apiv1.KeyManager, profile Profile, pq, traditional KMSKeyReference, limits DERLimits) ([]byte, error) {
	if managedReferences(pq, traditional) {
		if err := validKMSReferences(manager, profile, pq, traditional); err != nil {
			return nil, err
		}
		public, err := manager.(pairManager).EnrollCompositePair(profile, pq, traditional)
		if err != nil {
			return nil, err
		}
		if public == nil || public.Profile() != profile {
			return nil, ErrKey
		}
		return MarshalSubjectPublicKeyInfo(public, limits)
	}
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
	if managedReferences(pq, traditional) {
		if err := validKMSReferences(manager, profile, pq, traditional); err != nil {
			return nil, err
		}
		signer, err := manager.(pairManager).OpenCompositePair(profile, pq, traditional, expectedSPKI)
		if err != nil || signer == nil || signer.public == nil || signer.profile != profile || !bytes.Equal(signer.public.Bytes(), info.Key().Bytes()) {
			return nil, errors.Join(ErrKey, signer.Close())
		}
		return signer, nil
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
	if signer.owned != nil {
		signer.owned.Destroy()
		signer.owned = nil
	}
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
	var opts crypto.SignerOpts = spec.hash
	if spec.kind == tradPSS {
		opts = spec.pssOptions()
	}
	traditionalSignature, err := signer.traditional.Sign(rand.Reader, spec.traditionalDigest(rep), opts)
	if err != nil || len(traditionalSignature) == 0 {
		return nil, ErrSignature
	}
	complete := append(append(make([]byte, 0, len(pqSignature)+len(traditionalSignature)), pqSignature...), traditionalSignature...)
	if err := Verify(signer.public, message, complete, context); err != nil {
		return nil, ErrSignature
	}
	return complete, nil
}

// TakeKMSSigner moves the entire decrypted pair into an opaque signing handle.
// Both components move together. The source is invalidated on success and the
// caller must exclude concurrent use during this transfer.
func (key *PrivateKey) TakeKMSSigner() (*KMSSigner, error) {
	if key == nil || key.pq == nil {
		return nil, ErrKey
	}
	traditional, ok := key.traditional.(crypto.Signer)
	if bp, isBrainpool := key.traditional.(*brainpool.PrivateKey); isBrainpool && bp != nil {
		traditional = brainpoolHandle{bp}
	} else if !ok || signerIsNil(traditional) {
		return nil, ErrKey
	}
	public, err := publicFromKMSSigners(key.profile, key.pq, traditional)
	if err != nil {
		return nil, err
	}
	pair := *key
	key.pq, key.traditional = nil, nil
	return &KMSSigner{
		profile:     pair.profile,
		public:      public,
		pq:          pair.pq,
		traditional: traditional,
		owned:       &pair,
	}, nil
}

type brainpoolHandle struct{ key *brainpool.PrivateKey }

func (h brainpoolHandle) Public() crypto.PublicKey { return h.key.PublicKey() }
func (h brainpoolHandle) Sign(_ io.Reader, digest []byte, _ crypto.SignerOpts) ([]byte, error) {
	return h.key.SignASN1(digest)
}
