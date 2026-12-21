//go:build cgo && !nopkcs11

package pkcs11

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"io"
	"math/big"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"time"

	"github.com/ThalesGroup/crypto11"
	cryptoki "github.com/miekg/pkcs11"
	"github.com/pkg/errors"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/internal/utils/cryptoutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/uri"
)

// Scheme is the scheme used in uris, the string "pkcs11".
const Scheme = string(apiv1.PKCS11)

// DefaultRSASize is the number of bits of a new RSA key if no size has been
// specified.
const DefaultRSASize = 3072

// P11 defines the methods on crypto11.Context that this package will use. This
// interface will be used for unit testing.
type P11 interface {
	FindKeyPairs(id, label []byte) ([]crypto11.Signer, error)
	FindCertificate(id, label []byte, serial *big.Int) (*x509.Certificate, error)
	ImportCertificateWithAttributes(template crypto11.AttributeSet, certificate *x509.Certificate) error
	DeleteCertificate(id, label []byte, serial *big.Int) error
	GenerateRSAKeyPairWithAttributes(public, private crypto11.AttributeSet, bits int) (crypto11.SignerDecrypter, error)
	GenerateECDSAKeyPairWithAttributes(public, private crypto11.AttributeSet, curve elliptic.Curve) (crypto11.Signer, error)
	Close() error
}

var p11Configure = func(config *crypto11.Config) (P11, error) {
	return crypto11.Configure(config)
}

// PKCS11 is the implementation of a KMS using the PKCS #11 standard.
type PKCS11 struct {
	p11      P11
	pq       *pqBackend
	closed   sync.Once
	closeErr error
}

func (k *PKCS11) ready() bool {
	return k != nil && k.p11 != nil
}

// New returns a new PKCS#11 KMS. To initialize it, you need to provide a URI
// with the following format:
//
//   - pkcs11:token=smallstep?pin-value=password
//   - pkcs11:serial=1a2b3c4d5e6f?pin-source=/path/to/pin.txt
//   - pkcs11:slot-id=5?pin-value=password
//   - pkcs11:module-path=/path/to/module.so;token=smallstep?pin-value=password
//   - pkcs11:token=smallstep;max-sessions=100?pin-value=password
//
// The scheme is "pkcs11"; "token", "serial", or "slot-id" defines the
// cryptographic device to use. "module-path" is the path of the PKCS#11 module
// to use. It will default to the proxy module of the p11-kit project if none is
// specified (p11-kit-proxy.so). "pin-value" provides the user's PIN, and
// "pin-source" defines a file that contains the PIN. "max-sessions" defines the
// maximum number of PKCS#11 sessions, it defaults to 1024.
// PQ operations additionally require an absolute module-path and a
// module-sha256 attribute containing the expected 64-digit hexadecimal
// SHA-256 of that module. Classical keys retain their URI syntax without
// this attribute. An absolute module path is canonicalized for both kinds
// of key, and a quarantined absolute path is refused on new managers.
//
// A cryptographic key or object is identified by its "id" or "object"
// attributes. The "id" is the key identifier for the object, it's a hexadecimal
// string, and it will set the CKA_ID attribute of the object. The "object" is
// the name of the object, and it will set the CKA_LABEL attribute. Only one
// attribute is required to identify a key, but this package requires both to
// create a new key. The complete URI for a key looks like this:
//
//   - pkcs11:token=smallstep;id=0a10;object=ec-key?pin-value=password
//   - pkcs11:token=smallstep;id=%0a%10?pin-source=/path/to/pin.txt
//   - pkcs11:token=smallstep;object=ec-key?pin-value=password
func New(_ context.Context, opts apiv1.Options) (*PKCS11, error) {
	if opts.URI == "" {
		return nil, errors.New("kms uri is required")
	}

	var config crypto11.Config
	u, err := uri.ParseWithScheme(Scheme, opts.URI)
	if err != nil {
		return nil, errors.New("invalid PKCS#11 KMS URI")
	}

	config.TokenLabel = u.Get("token")
	config.TokenSerial = u.Get("serial")
	if v := u.Get("slot-id"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return nil, errors.New("kms uri 'slot-id' is not valid")
		}
		config.SlotNumber = &n
	}
	if v := u.Get("max-sessions"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return nil, errors.New("kms uri 'max-sessions' is not valid")
		}
		config.MaxSessions = n
	}

	// Get module or default to use p11-kit-proxy.so.
	//
	// pkcs11.New(module string) will use dlopen that will look for the
	// given library in the appropriate paths, so there's no need to provide
	// the full path.
	if config.Path = u.Get("module-path"); config.Path == "" {
		config.Path = defaultModule
	}
	var pqModuleDigest []byte
	var pqOperationTimeout time.Duration
	if value := u.Get("sign-timeout"); value != "" {
		pqOperationTimeout, err = time.ParseDuration(value)
		if err != nil || pqOperationTimeout <= 0 {
			return nil, errors.New("invalid PKCS#11 sign-timeout")
		}
	}
	if encoded := u.Get("module-sha256"); encoded != "" {
		pqModuleDigest, err = hex.DecodeString(encoded)
		if err != nil || len(pqModuleDigest) != sha256.Size {
			return nil, errors.New("invalid PKCS#11 PQ module SHA-256 pin")
		}
		config.Path, err = verifyPQModule(config.Path, pqModuleDigest)
		if err != nil {
			return nil, err
		}
		if pqModuleQuarantined(config.Path, pqModuleDigest) {
			return nil, errors.New("PKCS#11 module is quarantined; restart the process")
		}
	}
	pqPath := config.Path
	if filepath.IsAbs(config.Path) {
		if canonical, resolveErr := filepath.EvalSymlinks(config.Path); resolveErr == nil {
			pqPath = canonical
			config.Path = canonical
		}
		if pqModuleQuarantined(pqPath, pqModuleDigest) {
			return nil, errors.New("PKCS#11 module is quarantined; restart the process")
		}
	}

	// We will allow empty pins as some modules might not have a pin by default.
	// This is the case for softoken, which is used to read NSS databases.
	config.Pin = u.Pin()
	if config.Pin == "" && opts.Pin != "" {
		config.Pin = opts.Pin
	}
	// If no pin is set, assume that the token does not support login.
	if config.Pin == "" && !u.Has("pin-value") && !u.Has("pin-source") {
		config.LoginNotSupported = true
	}

	switch {
	case config.TokenLabel == "" && config.TokenSerial == "" && config.SlotNumber == nil:
		return nil, errors.New("kms uri 'token', 'serial' or 'slot-id' are required")
	case config.TokenLabel != "" && config.TokenSerial != "":
		return nil, errors.New("kms uri 'token' and 'serial' are mutually exclusive")
	case config.TokenLabel != "" && config.SlotNumber != nil:
		return nil, errors.New("kms uri 'token' and 'slot-id' are mutually exclusive")
	case config.TokenSerial != "" && config.SlotNumber != nil:
		return nil, errors.New("kms uri 'serial' and 'slot-id' are mutually exclusive")
	}

	p11, err := p11Configure(&config)
	if err != nil {
		return nil, errors.New("error initializing PKCS#11 module")
	}

	return &PKCS11{
		p11: p11,
		pq: &pqBackend{
			path: pqPath, tokenLabel: config.TokenLabel,
			tokenSerial: config.TokenSerial, slotNumber: config.SlotNumber,
			loginNeeded: !config.LoginNotSupported, pin: config.Pin,
			moduleDigest:     pqModuleDigest,
			operationTimeout: pqOperationTimeout,
		},
	}, nil
}

// defaultModule defines the defaultModule used, in this case is the
// p11-kit-proxy provided by p11-kit.
var defaultModule = "p11-kit-proxy.so"

func init() {
	switch runtime.GOOS {
	case "darwin":
		defaultModule = "p11-kit-proxy.dylib"
	case "windows":
		defaultModule = "p11-kit-proxy.dll"
	}
	apiv1.Register(apiv1.PKCS11, func(ctx context.Context, opts apiv1.Options) (apiv1.KeyManager, error) {
		return New(ctx, opts)
	})
}

// GetPublicKey returns the public key stored in the object identified by the name URI.
func (k *PKCS11) GetPublicKey(req *apiv1.GetPublicKeyRequest) (crypto.PublicKey, error) {
	if req == nil {
		return nil, errors.New("getPublicKeyRequest is required")
	}
	if !k.ready() {
		return nil, errors.New("PKCS#11 backend is unavailable")
	}
	if req.Name == "" {
		return nil, errors.New("getPublicKeyRequest 'name' cannot be empty")
	}
	if req.SignatureProfile != "" {
		profile, err := parsePQProfile(req.SignatureProfile)
		if err != nil {
			return nil, err
		}
		if k.pq == nil {
			return nil, errors.New("PKCS#11 PQ backend is unavailable")
		}
		return k.pq.publicKey(req.Name, profile)
	}

	id, label, err := parseObject(req.Name)
	if err != nil {
		return nil, err
	}
	signer, err := findKeyPair(k.p11, id, label)
	if err != nil {
		return nil, errors.Wrap(err, "getPublicKey failed")
	}
	if err := proveUsableKeyPair(signer); err != nil {
		return nil, err
	}
	if k.pq != nil && len(k.pq.moduleDigest) != 0 {
		if public, ok := signer.Public().(*ecdsa.PublicKey); ok {
			if err := k.pq.validateTraditionalEC(req.Name, public); err != nil {
				return nil, errors.New("PKCS#11 EC public key validation failed")
			}
		}
	}

	return signer.Public(), nil
}

// CreateKey generates a new key in the PKCS#11 module and returns the public key.
func (k *PKCS11) CreateKey(req *apiv1.CreateKeyRequest) (*apiv1.CreateKeyResponse, error) {
	if req == nil {
		return nil, errors.New("createKeyRequest is required")
	}
	if !k.ready() {
		return nil, errors.New("PKCS#11 backend is unavailable")
	}
	switch {
	case req.Name == "":
		return nil, errors.New("createKeyRequest 'name' cannot be empty")
	case req.Bits < 0:
		return nil, errors.New("createKeyRequest 'bits' cannot be negative")
	}
	profileName := req.SignatureProfile
	switch req.SignatureAlgorithm {
	case apiv1.MLDSA44, apiv1.MLDSA65, apiv1.MLDSA87:
		if profileName != "" && profileName != req.SignatureAlgorithm.String() {
			return nil, errors.New("PKCS#11 signature profile conflicts with algorithm")
		}
		profileName = req.SignatureAlgorithm.String()
	case apiv1.PureEd25519:
		if profileName != "" && profileName != "Ed25519" {
			return nil, errors.New("PKCS#11 signature profile conflicts with algorithm")
		}
		profileName = "Ed25519"
	}
	if profileName != "" {
		profile, err := parsePQProfile(profileName)
		if err != nil {
			return nil, err
		}
		if profile.kind == pqSLHDSA && req.SignatureAlgorithm != apiv1.UnspecifiedSignAlgorithm {
			return nil, errors.New("SLH-DSA requires an unspecified signature algorithm")
		}
		if profile.kind == pqMLDSA && req.SignatureAlgorithm != apiv1.UnspecifiedSignAlgorithm && req.SignatureAlgorithm.String() != profile.name {
			return nil, errors.New("PKCS#11 signature profile conflicts with algorithm")
		}
		if profile.kind == pqEd25519 && req.SignatureAlgorithm != apiv1.PureEd25519 {
			return nil, errors.New("Ed25519 requires its explicit signature algorithm")
		}
		if req.Extractable || req.Bits != 0 {
			return nil, errors.New("PKCS#11 PQ key cannot be extractable or set RSA bits")
		}
		if k.pq == nil {
			return nil, errors.New("PKCS#11 PQ backend is unavailable")
		}
		public, err := k.pq.createKey(req.Name, profile)
		if err != nil {
			return nil, err
		}
		return &apiv1.CreateKeyResponse{
			Name: req.Name, PublicKey: public,
			CreateSignerRequest: apiv1.CreateSignerRequest{
				SigningKey: req.Name, SignatureProfile: profile.name,
			},
		}, nil
	}

	// A v3.2 module can already hold a PQ object under either identifier.
	// Check both before asking crypto11 to create a classical key.
	if k.pq != nil && len(k.pq.moduleDigest) != 0 {
		if isECDSAKeyRequest(req.SignatureAlgorithm) && req.Extractable {
			return nil, errors.New("pinned PKCS#11 EC keys must be nonextractable")
		}
		id, label, err := parsePQObject(req.Name)
		if err != nil {
			return nil, err
		}
		if err := k.pq.withClassicalSession(false, func(ctx pqCryptoki, session cryptoki.SessionHandle) error {
			return pqEnsureUnusedKeyIdentity(ctx, session, id, label)
		}); err != nil {
			return nil, err
		}
		if isECDSAKeyRequest(req.SignatureAlgorithm) {
			if err := k.pq.requireECMechanisms(); err != nil {
				return nil, err
			}
		}
	}
	signer, err := generateKey(k.p11, req)
	if err != nil {
		return nil, errors.Wrap(err, "createKey failed")
	}
	if k.pq != nil && len(k.pq.moduleDigest) != 0 {
		if public, ok := signer.Public().(*ecdsa.PublicKey); ok {
			if err := k.pq.validateTraditionalEC(req.Name, public); err != nil {
				return nil, errors.New("PKCS#11 EC key validation failed; key may remain on token")
			}
		}
	}
	if err := proveSigningPair(signer); err != nil {
		return nil, errors.New("PKCS#11 generated key pair proof failed; key may remain on token")
	}

	return &apiv1.CreateKeyResponse{
		Name:      req.Name,
		PublicKey: signer.Public(),
		CreateSignerRequest: apiv1.CreateSignerRequest{
			SigningKey: req.Name,
		},
	}, nil
}

func isECDSAKeyRequest(algorithm apiv1.SignatureAlgorithm) bool {
	switch algorithm {
	case apiv1.UnspecifiedSignAlgorithm, apiv1.ECDSAWithSHA256,
		apiv1.ECDSAWithSHA384, apiv1.ECDSAWithSHA512:
		return true
	default:
		return false
	}
}

// CreateSigner creates a signer using a key present in the PKCS#11 module.
func (k *PKCS11) CreateSigner(req *apiv1.CreateSignerRequest) (crypto.Signer, error) {
	if req == nil {
		return nil, errors.New("createSignerRequest is required")
	}
	if !k.ready() {
		return nil, errors.New("PKCS#11 backend is unavailable")
	}
	if req.SigningKey == "" {
		return nil, errors.New("createSignerRequest 'signingKey' cannot be empty")
	}
	if req.SignatureProfile != "" {
		profile, err := parsePQProfile(req.SignatureProfile)
		if err != nil {
			return nil, err
		}
		if k.pq == nil {
			return nil, errors.New("PKCS#11 PQ backend is unavailable")
		}
		return k.pq.signer(req.SigningKey, profile)
	}

	signer, err := findSigner(k.p11, req.SigningKey)
	if err != nil {
		return nil, errors.Wrap(err, "createSigner failed")
	}
	if k.pq != nil && len(k.pq.moduleDigest) != 0 {
		if public, ok := signer.Public().(*ecdsa.PublicKey); ok {
			if err := k.pq.validateTraditionalEC(req.SigningKey, public); err != nil {
				return nil, errors.New("PKCS#11 EC signing key validation failed")
			}
		}
	}

	// crypto11 RSA keys panic on nil opts.
	if s, ok := signer.(crypto11.SignerDecrypter); ok {
		if _, ok := s.Public().(*rsa.PublicKey); ok {
			return &rsaSigner{s}, nil
		}
	}

	return signer, nil
}

// rsaSigner wraps a crypto11 RSA key to fail instead of panicking when Sign
// gets nil opts.
type rsaSigner struct {
	crypto11.SignerDecrypter
}

func (s *rsaSigner) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	digest, opts, err := cryptoutil.SignerOpts(s.Public(), digest, opts)
	if err != nil {
		return nil, errors.Wrap(err, "pkcs11 Sign failed")
	}
	return s.SignerDecrypter.Sign(rand, digest, opts)
}

// CreateDecrypter creates a decrypter using a key present in the PKCS#11
// module.
func (k *PKCS11) CreateDecrypter(req *apiv1.CreateDecrypterRequest) (crypto.Decrypter, error) {
	if req == nil || !k.ready() {
		return nil, errors.New("PKCS#11 decrypter request or backend is unavailable")
	}
	if req.DecryptionKey == "" {
		return nil, errors.New("createDecrypterRequest 'decryptionKey' cannot be empty")
	}

	id, label, err := parseObject(req.DecryptionKey)
	if err != nil {
		return nil, err
	}
	signer, err := findKeyPair(k.p11, id, label)
	if err != nil {
		return nil, errors.Wrap(err, "createDecrypterRequest failed")
	}
	if err := proveDecryptionPair(signer); err != nil {
		return nil, err
	}

	// Only RSA keys will implement the Decrypter interface.
	if _, ok := signer.Public().(*rsa.PublicKey); ok {
		if dec, ok := signer.(crypto.Decrypter); ok {
			return dec, nil
		}
	}
	return nil, errors.New("createDecrypterRequest failed: signer does not implement crypto.Decrypter")
}

// LoadCertificate implements kms.CertificateManager and loads a certificate
// from the YubiKey.
func (k *PKCS11) LoadCertificate(req *apiv1.LoadCertificateRequest) (*x509.Certificate, error) {
	if req == nil || !k.ready() {
		return nil, errors.New("PKCS#11 certificate request or backend is unavailable")
	}
	if req.Name == "" {
		return nil, errors.New("loadCertificateRequest 'name' cannot be nil")
	}
	cert, err := findCertificate(k.p11, req.Name)
	if err != nil {
		return nil, errors.Wrap(err, "loadCertificate failed")
	}
	return cert, nil
}

// StoreCertificate implements kms.CertificateManager and stores a certificate
// in the YubiKey.
func (k *PKCS11) StoreCertificate(req *apiv1.StoreCertificateRequest) error {
	if req == nil || !k.ready() {
		return errors.New("PKCS#11 certificate request or backend is unavailable")
	}
	switch {
	case req.Name == "":
		return errors.New("storeCertificateRequest 'name' cannot be empty")
	case req.Certificate == nil:
		return errors.New("storeCertificateRequest 'Certificate' cannot be nil")
	}

	id, object, err := parseObject(req.Name)
	if err != nil {
		return errors.Wrap(err, "storeCertificate failed")
	}

	// Enforce the use of both id and labels. This is not strictly necessary in
	// PKCS #11, but it's a good practice.
	if len(id) == 0 || len(object) == 0 {
		return errors.New("PKCS#11 certificate ID and label are required")
	}

	cert, err := k.p11.FindCertificate(id, object, nil)
	if err != nil {
		return errors.Wrap(err, "storeCertificate failed")
	}
	if cert != nil {
		return errors.Wrap(apiv1.AlreadyExistsError{
			Message: "PKCS#11 certificate already exists",
		}, "storeCertificate failed")
	}

	// Import certificate with the necessary attributes.
	template, err := crypto11.NewAttributeSetWithIDAndLabel(id, object)
	if err != nil {
		return errors.Wrap(err, "storeCertificate failed")
	}
	if req.Extractable {
		if err := template.Set(crypto11.CkaExtractable, true); err != nil {
			return errors.Wrap(err, "storeCertificate failed")
		}
	}
	if err := k.p11.ImportCertificateWithAttributes(template, req.Certificate); err != nil {
		return errors.Wrap(err, "storeCertificate failed")
	}

	return nil
}

// DeleteKey is a utility function to delete a key given an uri.
func (k *PKCS11) DeleteKey(u string) error {
	if !k.ready() {
		return errors.New("PKCS#11 backend is unavailable")
	}
	id, object, err := parseObject(u)
	if err != nil {
		return errors.Wrap(err, "deleteKey failed")
	}
	signer, err := findKeyPair(k.p11, id, object)
	if err != nil && !errors.Is(err, apiv1.NotFoundError{}) {
		return errors.Wrap(err, "deleteKey failed")
	}
	if signer == nil {
		return nil
	}
	if err := proveUsableKeyPair(signer); err != nil {
		return err
	}
	if err := signer.Delete(); err != nil {
		return errors.Wrap(err, "deleteKey failed")
	}
	return nil
}

// DeleteCertificate is a utility function to delete a certificate given an uri.
func (k *PKCS11) DeleteCertificate(u string) error {
	if !k.ready() {
		return errors.New("PKCS#11 backend is unavailable")
	}
	id, object, err := parseObject(u)
	if err != nil {
		return errors.Wrap(err, "deleteCertificate failed")
	}
	if err := k.p11.DeleteCertificate(id, object, nil); err != nil {
		return errors.Wrap(err, "deleteCertificate failed")
	}
	return nil
}

// Close releases the connection to the PKCS#11 module.
func (k *PKCS11) Close() error {
	if !k.ready() {
		return errors.New("PKCS#11 backend is unavailable")
	}
	k.closed.Do(func() {
		if k.pq != nil {
			k.closeErr = k.pq.closeWithContext(func() error {
				return errors.Wrap(k.p11.Close(), "error closing pkcs#11 context")
			})
			return
		}
		k.closeErr = errors.Wrap(k.p11.Close(), "error closing pkcs#11 context")
	})
	return k.closeErr
}

func toByte(s string) []byte {
	if s == "" {
		return nil
	}
	return []byte(s)
}

func parseObject(rawuri string) ([]byte, []byte, error) {
	u, err := uri.ParseWithScheme(Scheme, rawuri)
	if err != nil {
		return nil, nil, errors.New("invalid PKCS#11 object URI")
	}
	id := u.GetEncoded("id")
	object := u.Get("object")
	if len(id) == 0 && object == "" {
		return nil, nil, errors.New("PKCS#11 object ID or label is required")
	}

	return id, toByte(object), nil
}

func generateKey(ctx P11, req *apiv1.CreateKeyRequest) (crypto11.Signer, error) {
	id, object, err := parseObject(req.Name)
	if err != nil {
		return nil, err
	}

	signer, err := findKeyPair(ctx, id, object)
	if err != nil && !errors.Is(err, apiv1.NotFoundError{}) {
		return nil, err
	}
	if signer != nil {
		return nil, apiv1.AlreadyExistsError{
			Message: "PKCS#11 key already exists",
		}
	}

	// Enforce the use of both id and labels. This is not strictly necessary in
	// PKCS #11, but it's a good practice.
	if len(id) == 0 || len(object) == 0 {
		return nil, errors.New("PKCS#11 key ID and label are required")
	}

	// Create template for public and private keys
	public, err := crypto11.NewAttributeSetWithIDAndLabel(id, object)
	if err != nil {
		return nil, err
	}
	private := public.Copy()
	if req.SignatureAlgorithm == apiv1.UnspecifiedSignAlgorithm ||
		req.SignatureAlgorithm == apiv1.ECDSAWithSHA256 ||
		req.SignatureAlgorithm == apiv1.ECDSAWithSHA384 ||
		req.SignatureAlgorithm == apiv1.ECDSAWithSHA512 {
		for _, attribute := range []struct {
			typ   crypto11.AttributeType
			value bool
		}{
			{crypto11.CkaToken, true},
			{crypto11.CkaPrivate, true},
			{crypto11.CkaSensitive, true},
			{crypto11.CkaExtractable, req.Extractable},
		} {
			if err := private.Set(attribute.typ, attribute.value); err != nil {
				return nil, err
			}
		}
	}
	if req.Extractable {
		if err := private.Set(crypto11.CkaExtractable, true); err != nil {
			return nil, err
		}
	}

	bits := req.Bits
	if bits == 0 {
		bits = DefaultRSASize
	}

	switch req.SignatureAlgorithm {
	case apiv1.UnspecifiedSignAlgorithm:
		return ctx.GenerateECDSAKeyPairWithAttributes(public, private, elliptic.P256())
	case apiv1.SHA256WithRSA, apiv1.SHA384WithRSA, apiv1.SHA512WithRSA:
		return ctx.GenerateRSAKeyPairWithAttributes(public, private, bits)
	case apiv1.SHA256WithRSAPSS, apiv1.SHA384WithRSAPSS, apiv1.SHA512WithRSAPSS:
		return ctx.GenerateRSAKeyPairWithAttributes(public, private, bits)
	case apiv1.ECDSAWithSHA256:
		return ctx.GenerateECDSAKeyPairWithAttributes(public, private, elliptic.P256())
	case apiv1.ECDSAWithSHA384:
		return ctx.GenerateECDSAKeyPairWithAttributes(public, private, elliptic.P384())
	case apiv1.ECDSAWithSHA512:
		return ctx.GenerateECDSAKeyPairWithAttributes(public, private, elliptic.P521())
	case apiv1.PureEd25519:
		return nil, fmt.Errorf("signature algorithm %s is not supported", req.SignatureAlgorithm)
	default:
		return nil, fmt.Errorf("signature algorithm %s is not supported", req.SignatureAlgorithm)
	}
}

func findKeyPair(ctx P11, id, label []byte) (crypto11.Signer, error) {
	signers, err := ctx.FindKeyPairs(id, label)
	if err != nil {
		return nil, errors.New("PKCS#11 key lookup failed")
	}
	switch len(signers) {
	case 0:
		return nil, apiv1.NotFoundError{Message: "PKCS#11 key not found"}
	case 1:
		return signers[0], nil
	default:
		return nil, errors.New("ambiguous PKCS#11 key identity")
	}
}

func findSigner(ctx P11, rawuri string) (crypto11.Signer, error) {
	id, object, err := parseObject(rawuri)
	if err != nil {
		return nil, err
	}
	signer, err := findKeyPair(ctx, id, object)
	if err != nil {
		return nil, err
	}
	if signer == nil {
		return nil, errors.New("PKCS#11 key not found")
	}
	if err := proveSigningPair(signer); err != nil {
		return nil, err
	}
	return signer, nil
}

func findCertificate(ctx P11, rawuri string) (*x509.Certificate, error) {
	u, err := uri.ParseWithScheme(Scheme, rawuri)
	if err != nil {
		return nil, errors.New("invalid PKCS#11 certificate URI")
	}
	id, object, serial := u.GetEncoded("id"), u.Get("object"), u.Get("serial")
	if len(id) == 0 && object == "" && serial == "" {
		return nil, errors.New("PKCS#11 certificate ID, label or serial is required")
	}

	var serialNumber *big.Int
	if serial != "" {
		b, err := hex.DecodeString(serial)
		if err != nil {
			return nil, errors.New("invalid PKCS#11 certificate serial")
		}
		serialNumber = new(big.Int).SetBytes(b)
	}

	cert, err := ctx.FindCertificate(id, toByte(object), serialNumber)
	if err != nil {
		return nil, errors.Wrap(err, "error finding PKCS#11 certificate")
	}
	if cert == nil {
		return nil, errors.New("PKCS#11 certificate not found")
	}
	return cert, nil
}

var _ apiv1.CertificateManager = (*PKCS11)(nil)
