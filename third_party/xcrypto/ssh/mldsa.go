// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build go1.27 && !fips140v1.0

package ssh

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"errors"
	"fmt"
	"io"
	"math/big"
)

// mldsaKeyAlgos are the public key algorithms based on ML-DSA implemented by
// this package.
var mldsaKeyAlgos = []string{
	KeyAlgoMLDSA44,
	KeyAlgoMLDSA65,
	KeyAlgoMLDSA87,
	KeyAlgoMLDSA44Ed25519,
}

// mldsaCertAlgos are the certificate algorithms for the keys in mldsaKeyAlgos.
var mldsaCertAlgos = []string{
	CertAlgoMLDSA44v01Go,
	CertAlgoMLDSA65v01Go,
	CertAlgoMLDSA87v01Go,
	CertAlgoMLDSA44Ed25519,
}

var errNotMLDSAKey = errors.New("ssh: not an ML-DSA key")

// mldsaParameters returns the ML-DSA parameter set for the given public key
// algorithm name.
func mldsaParameters(algo string) (mldsa.Parameters, error) {
	switch algo {
	case KeyAlgoMLDSA44:
		return mldsa.MLDSA44(), nil
	case KeyAlgoMLDSA65:
		return mldsa.MLDSA65(), nil
	case KeyAlgoMLDSA87:
		return mldsa.MLDSA87(), nil
	default:
		return mldsa.Parameters{}, fmt.Errorf("ssh: not an ML-DSA algorithm: %q", algo)
	}
}

// mldsaKeyAlgo returns the public key algorithm name for the given ML-DSA
// parameter set.
func mldsaKeyAlgo(params mldsa.Parameters) string {
	switch params {
	case mldsa.MLDSA44():
		return KeyAlgoMLDSA44
	case mldsa.MLDSA65():
		return KeyAlgoMLDSA65
	case mldsa.MLDSA87():
		return KeyAlgoMLDSA87
	default:
		panic("ssh: internal error: unknown ML-DSA parameter set: " + params.String())
	}
}

// mldsaPublicKey implements PublicKey for the ML-DSA algorithms of [SSH-MLDSA].
type mldsaPublicKey struct {
	key *mldsa.PublicKey
}

func (k *mldsaPublicKey) Type() string {
	return mldsaKeyAlgo(k.key.Parameters())
}

func parseMLDSA(in []byte, algo string) (out PublicKey, rest []byte, err error) {
	params, err := mldsaParameters(algo)
	if err != nil {
		return nil, nil, err
	}

	var w struct {
		KeyBytes []byte
		Rest     []byte `ssh:"rest"`
	}

	if err := Unmarshal(in, &w); err != nil {
		return nil, nil, err
	}

	key, err := mldsa.NewPublicKey(params, w.KeyBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("ssh: invalid %s public key: %v", params, err)
	}

	return &mldsaPublicKey{key: key}, w.Rest, nil
}

func (k *mldsaPublicKey) Marshal() []byte {
	w := struct {
		Name     string
		KeyBytes []byte
	}{
		k.Type(),
		k.key.Bytes(),
	}
	return Marshal(&w)
}

func (k *mldsaPublicKey) Verify(b []byte, sig *Signature) error {
	if sig.Format != k.Type() {
		return fmt.Errorf("ssh: signature type %q for key type %q", sig.Format, k.Type())
	}
	// nil options select pure ML-DSA with an empty context, as required by
	// [SSH-MLDSA], Sections 6 and 8.
	if err := mldsa.Verify(k.key, b, sig.Blob, nil); err != nil {
		return errors.New("ssh: signature did not verify")
	}

	return nil
}

func (k *mldsaPublicKey) CryptoPublicKey() crypto.PublicKey {
	return k.key
}

// newMLDSAPublicKey returns a PublicKey wrapping key.
func newMLDSAPublicKey(key crypto.PublicKey) (PublicKey, error) {
	switch k := key.(type) {
	case *mldsa.PublicKey:
		if k == nil || *k == (mldsa.PublicKey{}) {
			return nil, errors.New("ssh: invalid ML-DSA public key")
		}
		return &mldsaPublicKey{key: k}, nil
	default:
		return nil, errNotMLDSAKey
	}
}

// newSSHCompositePublicKey returns a PublicKey wrapping key.
func newSSHCompositePublicKey(key *CompositePublicKey) (PublicKey, error) {
	if key == nil || key.params == nil || key.mldsa == nil ||
		(key.params.algo == KeyAlgoMLDSA87P384 && key.ecdsa == nil) {
		return nil, errors.New("ssh: invalid composite public key")
	}
	return &sshCompositePublicKey{key: key}, nil
}

// sshCompositePublicKey implements PublicKey for the composite algorithms of
// [SSH-COMPOSITE-SIGS].
type sshCompositePublicKey struct {
	key *CompositePublicKey
}

func (k *sshCompositePublicKey) Type() string {
	return k.key.params.algo
}

func parseComposite(in []byte, algo string) (out PublicKey, rest []byte, err error) {
	var w struct {
		KeyBytes []byte
		Rest     []byte `ssh:"rest"`
	}

	if err := Unmarshal(in, &w); err != nil {
		return nil, nil, err
	}

	key, err := newCompositePublicKey(algo, w.KeyBytes)
	if err != nil {
		return nil, nil, err
	}

	return &sshCompositePublicKey{key: key}, w.Rest, nil
}

func (k *sshCompositePublicKey) Marshal() []byte {
	w := struct {
		Name     string
		KeyBytes []byte
	}{
		k.Type(),
		k.key.bytes(),
	}
	return Marshal(&w)
}

func (k *sshCompositePublicKey) Verify(b []byte, sig *Signature) error {
	if sig.Format != k.Type() {
		return fmt.Errorf("ssh: signature type %q for key type %q", sig.Format, k.Type())
	}
	return k.key.verify(b, nil, sig.Blob)
}

func (k *sshCompositePublicKey) CryptoPublicKey() crypto.PublicKey {
	return k.key
}

type openSSHCompositePrivateKey struct {
	Pub     []byte
	Priv    []byte
	Comment string
	Pad     []byte `ssh:"rest"`
}

// parseOpenSSHCompositePrivateKey parses the key fields of an OpenSSH private
// key of the composite algorithm algo.
func parseOpenSSHCompositePrivateKey(algo string, in []byte) (crypto.PrivateKey, error) {
	var key openSSHCompositePrivateKey
	if err := Unmarshal(in, &key); err != nil {
		return nil, err
	}

	if err := checkOpenSSHKeyPadding(key.Pad); err != nil {
		return nil, err
	}

	pk, err := NewCompositePrivateKey(algo, key.Priv)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(pk.publicKey().bytes(), key.Pub) {
		return nil, errors.New("ssh: public key does not match private key")
	}
	return pk, nil
}

// marshalOpenSSHCompositePrivateKey returns the key type, the public key blob
// and the key fields of an OpenSSH private key for key.
func marshalOpenSSHCompositePrivateKey(k *CompositePrivateKey, comment string) (keyType string, pubKey, rest []byte, err error) {
	if k == nil || k.params == nil || k.mldsa == nil ||
		(k.params.algo == KeyAlgoMLDSA87P384 && k.ecdsa == nil) {
		return "", nil, nil, errors.New("ssh: invalid composite private key")
	}
	keyType = k.Algorithm()
	pub := k.publicKey().bytes()
	pubKey = Marshal(struct {
		KeyType string
		Pub     []byte
	}{keyType, pub})
	privateBytes := k.Bytes()
	defer clear(privateBytes)
	rest = Marshal(openSSHCompositePrivateKey{
		Pub:     pub,
		Priv:    privateBytes,
		Comment: comment,
	})
	return keyType, pubKey, rest, nil
}

// compositePrefix is the prefix of the message representative M' of
// [SSH-COMPOSITE-SIGS], Section 4.2.2.
const compositePrefix = "CompositeAlgorithmSignatures2025"

// compositeParams describes a composite algorithm of [SSH-COMPOSITE-SIGS].
type compositeParams struct {
	algo  string
	label string
	mldsa mldsa.Parameters
}

var compositeAlgos = map[string]*compositeParams{
	KeyAlgoMLDSA44Ed25519: {
		algo:  KeyAlgoMLDSA44Ed25519,
		label: "COMPSIG-MLDSA44-Ed25519-SHA512",
		mldsa: mldsa.MLDSA44(),
	},
	KeyAlgoMLDSA87P384: {
		algo:  KeyAlgoMLDSA87P384,
		label: "COMPSIG-MLDSA87-ECDSA-P384-SHA512",
		mldsa: mldsa.MLDSA87(),
	},
}

func compositeParamsForAlgo(algo string) (*compositeParams, error) {
	p, ok := compositeAlgos[algo]
	if !ok {
		return nil, fmt.Errorf("ssh: unsupported composite algorithm %q: %w", algo, errors.ErrUnsupported)
	}
	return p, nil
}

func (p *compositeParams) privateKeySize() int {
	return mldsa.PrivateKeySize + ed25519.SeedSize
}

func (p *compositeParams) publicKeySize() int {
	return p.mldsa.PublicKeySize() + ed25519.PublicKeySize
}

func (p *compositeParams) signatureSize() int {
	return p.mldsa.SignatureSize() + ed25519.SignatureSize
}

// message returns the message representative M' of [SSH-COMPOSITE-SIGS],
// Section 4.2.2.
func (p *compositeParams) message(message, ctx []byte) ([]byte, error) {
	if len(ctx) > 255 {
		return nil, errors.New("ssh: context too long")
	}
	h := sha512.Sum512(message)
	m := make([]byte, 0, len(compositePrefix)+len(p.label)+1+len(ctx)+len(h))
	m = append(m, compositePrefix...)
	m = append(m, p.label...)
	m = append(m, byte(len(ctx)))
	m = append(m, ctx...)
	return append(m, h[:]...), nil
}

// CompositePrivateKey is a private key of a composite algorithm of
// [SSH-COMPOSITE-SIGS], such as [KeyAlgoMLDSA44Ed25519]. It implements
// [crypto.Signer].
//
// A CompositePrivateKey is safe for concurrent use.
type CompositePrivateKey struct {
	params  *compositeParams
	mldsa   *mldsa.PrivateKey
	ed25519 ed25519.PrivateKey
	ecdsa   *ecdsa.PrivateKey
}

// CompositePublicKey is a public key of a composite algorithm of
// [SSH-COMPOSITE-SIGS].
//
// A CompositePublicKey is safe for concurrent use.
type CompositePublicKey struct {
	params  *compositeParams
	mldsa   *mldsa.PublicKey
	ed25519 ed25519.PublicKey
	ecdsa   *ecdsa.PublicKey
}

// GenerateCompositeKey generates a new private key for the composite
// algorithm algo, drawing random bytes from a secure source.
//
// It returns an error wrapping [errors.ErrUnsupported] if algo is not a
// supported composite algorithm, before Go 1.27, or when using the FIPS 140-3
// Go Cryptographic Module v1.0.0.
func GenerateCompositeKey(algo string) (*CompositePrivateKey, error) {
	p, err := compositeParamsForAlgo(algo)
	if err != nil {
		return nil, err
	}
	mk, err := mldsa.GenerateKey(p.mldsa)
	if err != nil {
		return nil, err
	}
	if algo == KeyAlgoMLDSA87P384 {
		ek, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			return nil, err
		}
		return &CompositePrivateKey{params: p, mldsa: mk, ecdsa: ek}, nil
	}
	_, ek, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, err
	}
	return &CompositePrivateKey{params: p, mldsa: mk, ed25519: ek}, nil
}

// NewCompositePrivateKey decodes a private key of the composite algorithm
// algo from its composite raw private key, defined in [SSH-COMPOSITE-SIGS],
// Section 4.1. For [KeyAlgoMLDSA44Ed25519], that is the 32-byte ML-DSA-44
// seed followed by the 32-byte Ed25519 seed. For [KeyAlgoMLDSA87P384], it is
// the 32-byte ML-DSA-87 seed followed by the SSH mpint P-384 scalar. The component private keys must
// not be reused in a standalone key or in another composite key.
//
// It returns an error wrapping [errors.ErrUnsupported] if algo is not a
// supported composite algorithm, before Go 1.27, or when using the FIPS 140-3
// Go Cryptographic Module v1.0.0.
func NewCompositePrivateKey(algo string, key []byte) (*CompositePrivateKey, error) {
	p, err := compositeParamsForAlgo(algo)
	if err != nil {
		return nil, err
	}
	if algo == KeyAlgoMLDSA87P384 {
		return newCompositeP384PrivateKey(p, key)
	}
	if len(key) != p.privateKeySize() {
		return nil, fmt.Errorf("ssh: invalid %s private key size %d", algo, len(key))
	}
	mk, err := mldsa.NewPrivateKey(p.mldsa, key[:mldsa.PrivateKeySize])
	if err != nil {
		return nil, err
	}
	ek := ed25519.NewKeyFromSeed(key[mldsa.PrivateKeySize:])
	return &CompositePrivateKey{params: p, mldsa: mk, ed25519: ek}, nil
}

// Algorithm returns the public key algorithm of k, such as
// [KeyAlgoMLDSA44Ed25519].
func (k *CompositePrivateKey) Algorithm() string {
	if k.params == nil {
		return ""
	}
	return k.params.algo
}

// Bytes returns the composite raw private key of k, as accepted by
// [NewCompositePrivateKey].
func (k *CompositePrivateKey) Bytes() []byte {
	if k.mldsa == nil {
		return nil
	}
	if k.params.algo == KeyAlgoMLDSA87P384 {
		return compositeP384PrivateBytes(k)
	}
	mldsaBytes := k.mldsa.Bytes()
	ed25519Seed := k.ed25519.Seed()
	b := make([]byte, len(mldsaBytes)+len(ed25519Seed))
	copy(b, mldsaBytes)
	copy(b[len(mldsaBytes):], ed25519Seed)
	clear(mldsaBytes)
	clear(ed25519Seed)
	return b
}

// Public returns the corresponding [*CompositePublicKey].
func (k *CompositePrivateKey) Public() crypto.PublicKey {
	return k.publicKey()
}

func (k *CompositePrivateKey) publicKey() *CompositePublicKey {
	if k.mldsa == nil || k.params == nil ||
		(k.params.algo == KeyAlgoMLDSA87P384 && k.ecdsa == nil) {
		return &CompositePublicKey{}
	}
	if k.params.algo == KeyAlgoMLDSA87P384 {
		return &CompositePublicKey{
			params: k.params,
			mldsa:  k.mldsa.PublicKey(),
			ecdsa:  &k.ecdsa.PublicKey,
		}
	}
	return &CompositePublicKey{
		params:  k.params,
		mldsa:   k.mldsa.PublicKey(),
		ed25519: k.ed25519.Public().(ed25519.PublicKey),
	}
}

// Equal reports whether k and x are the same key.
func (k *CompositePrivateKey) Equal(x crypto.PrivateKey) bool {
	xk, ok := x.(*CompositePrivateKey)
	if !ok || xk == nil || k.mldsa == nil {
		return false
	}
	if k.params != xk.params || !k.mldsa.Equal(xk.mldsa) {
		return false
	}
	if k.params.algo == KeyAlgoMLDSA87P384 {
		if k.ecdsa == nil || xk.ecdsa == nil {
			return false
		}
		return k.ecdsa.Equal(xk.ecdsa)
	}
	return k.ed25519.Equal(xk.ed25519)
}

// Sign returns the composite signature of message with an empty context,
// defined in [SSH-COMPOSITE-SIGS], Section 4.2.2, not encoded in the SSH
// signature format. For [KeyAlgoMLDSA44Ed25519], that is the 2420-byte
// ML-DSA-44 signature followed by the 64-byte Ed25519 signature. The message
// is signed directly and must not be pre-hashed: opts.HashFunc must return
// zero. rand is ignored.
func (k *CompositePrivateKey) Sign(rand io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts != nil && opts.HashFunc() != 0 {
		return nil, errors.New("ssh: composite keys cannot sign hashed messages")
	}
	var ctx string
	switch o := opts.(type) {
	case *mldsa.Options:
		if o != nil {
			ctx = o.Context
		}
	case *ed25519.Options:
		ctx = o.Context
	}
	if ctx != "" {
		return nil, errors.New("ssh: composite keys don't support signature contexts")
	}
	if k.mldsa == nil {
		return nil, errors.New("ssh: invalid composite private key")
	}
	return k.sign(message, nil)
}

func (k *CompositePrivateKey) sign(message, ctx []byte) ([]byte, error) {
	m, err := k.params.message(message, ctx)
	if err != nil {
		return nil, err
	}
	sig, err := k.mldsa.Sign(nil, m, &mldsa.Options{Context: k.params.label})
	if err != nil {
		return nil, err
	}
	if k.params.algo == KeyAlgoMLDSA87P384 {
		return signCompositeP384(k.ecdsa, m, sig)
	}
	return append(sig, ed25519.Sign(k.ed25519, m)...), nil
}

// newCompositePublicKey decodes a public key of the composite algorithm algo
// from its encoding in [SSH-COMPOSITE-SIGS].
func newCompositePublicKey(algo string, encoding []byte) (*CompositePublicKey, error) {
	p, err := compositeParamsForAlgo(algo)
	if err != nil {
		return nil, err
	}
	if algo == KeyAlgoMLDSA87P384 {
		return newCompositeP384PublicKey(p, encoding)
	}
	if len(encoding) != p.publicKeySize() {
		return nil, fmt.Errorf("ssh: invalid %s public key size %d", algo, len(encoding))
	}
	n := p.mldsa.PublicKeySize()
	mk, err := mldsa.NewPublicKey(p.mldsa, encoding[:n])
	if err != nil {
		return nil, err
	}
	ek := bytes.Clone(encoding[n:])
	return &CompositePublicKey{params: p, mldsa: mk, ed25519: ek}, nil
}

// Algorithm returns the public key algorithm of k, such as
// [KeyAlgoMLDSA44Ed25519].
func (k *CompositePublicKey) Algorithm() string {
	if k.params == nil {
		return ""
	}
	return k.params.algo
}

func (k *CompositePublicKey) bytes() []byte {
	if k.params.algo == KeyAlgoMLDSA87P384 {
		return compositeP384PublicBytes(k)
	}
	b := make([]byte, 0, k.params.publicKeySize())
	b = append(b, k.mldsa.Bytes()...)
	return append(b, k.ed25519...)
}

// Equal reports whether k and x are the same key.
func (k *CompositePublicKey) Equal(x crypto.PublicKey) bool {
	xk, ok := x.(*CompositePublicKey)
	if !ok || xk == nil || k.mldsa == nil {
		return false
	}
	if k.params != xk.params || !k.mldsa.Equal(xk.mldsa) {
		return false
	}
	if k.params.algo == KeyAlgoMLDSA87P384 {
		if k.ecdsa == nil || xk.ecdsa == nil {
			return false
		}
		return k.ecdsa.Equal(xk.ecdsa)
	}
	return k.ed25519.Equal(xk.ed25519)
}

func (k *CompositePublicKey) verify(message, ctx, sig []byte) error {
	if k.params.algo == KeyAlgoMLDSA87P384 {
		return verifyCompositeP384(k, message, ctx, sig)
	}
	if len(sig) != k.params.signatureSize() {
		return errors.New("ssh: signature did not verify")
	}
	m, err := k.params.message(message, ctx)
	if err != nil {
		return err
	}
	n := k.params.mldsa.SignatureSize()
	mldsaErr := mldsa.Verify(k.mldsa, m, sig[:n], &mldsa.Options{Context: k.params.label})
	ed25519OK := ed25519.Verify(k.ed25519, m, sig[n:])
	if mldsaErr != nil || !ed25519OK {
		return errors.New("ssh: signature did not verify")
	}
	return nil
}

// The P-384 component uses SSH strings and mpints, so its raw key and
// signature lengths differ from the fixed-size Ed25519 composite.
func newCompositeP384PrivateKey(p *compositeParams, key []byte) (*CompositePrivateKey, error) {
	if len(key) < mldsa.PrivateKeySize+5 || len(key) > mldsa.PrivateKeySize+53 {
		return nil, errors.New("ssh: invalid composite P-384 private key size")
	}
	mk, err := mldsa.NewPrivateKey(p.mldsa, key[:mldsa.PrivateKeySize])
	if err != nil {
		return nil, err
	}
	scalar, rest, ok := parseString(key[mldsa.PrivateKeySize:])
	if !ok || len(rest) != 0 || len(scalar) == 0 || len(scalar) > 49 || scalar[0]&0x80 != 0 ||
		(len(scalar) > 1 && scalar[0] == 0 && scalar[1]&0x80 == 0) {
		return nil, errors.New("ssh: invalid composite P-384 private key")
	}
	if len(scalar) == 49 {
		if scalar[0] != 0 || scalar[1]&0x80 == 0 {
			return nil, errors.New("ssh: invalid composite P-384 private key")
		}
		scalar = scalar[1:]
	}
	var raw [48]byte
	copy(raw[len(raw)-len(scalar):], scalar)
	ek, err := ecdsa.ParseRawPrivateKey(elliptic.P384(), raw[:])
	clear(raw[:])
	if err != nil {
		return nil, errors.New("ssh: invalid composite P-384 private key")
	}
	return &CompositePrivateKey{params: p, mldsa: mk, ecdsa: ek}, nil
}

func compositeP384PrivateBytes(k *CompositePrivateKey) []byte {
	if k.ecdsa == nil || k.ecdsa.Curve != elliptic.P384() {
		return nil
	}
	mldsaBytes := k.mldsa.Bytes()
	ecdsaBytes := Marshal(struct{ D *big.Int }{k.ecdsa.D})
	b := make([]byte, len(mldsaBytes)+len(ecdsaBytes))
	copy(b, mldsaBytes)
	copy(b[len(mldsaBytes):], ecdsaBytes)
	clear(mldsaBytes)
	clear(ecdsaBytes)
	return b
}

func newCompositeP384PublicKey(p *compositeParams, encoding []byte) (*CompositePublicKey, error) {
	if len(encoding) != p.mldsa.PublicKeySize()+4+97 {
		return nil, errors.New("ssh: invalid composite P-384 public key size")
	}
	n := p.mldsa.PublicKeySize()
	mk, err := mldsa.NewPublicKey(p.mldsa, encoding[:n])
	if err != nil {
		return nil, err
	}
	point, rest, ok := parseString(encoding[n:])
	if !ok || len(rest) != 0 || len(point) != 97 || point[0] != 4 {
		return nil, errors.New("ssh: invalid composite P-384 public key")
	}
	ek, err := ecdsa.ParseUncompressedPublicKey(elliptic.P384(), point)
	if err != nil {
		return nil, errors.New("ssh: invalid composite P-384 public key")
	}
	return &CompositePublicKey{params: p, mldsa: mk, ecdsa: ek}, nil
}

func compositeP384PublicBytes(k *CompositePublicKey) []byte {
	if k.ecdsa == nil || k.ecdsa.Curve != elliptic.P384() {
		return nil
	}
	b := k.mldsa.Bytes()
	point := elliptic.Marshal(elliptic.P384(), k.ecdsa.X, k.ecdsa.Y)
	return append(b, Marshal(struct{ Q []byte }{point})...)
}

func signCompositeP384(key *ecdsa.PrivateKey, message, mldsaSignature []byte) ([]byte, error) {
	if key == nil || key.Curve != elliptic.P384() {
		return nil, errors.New("ssh: invalid composite private key")
	}
	digest := sha512.Sum384(message)
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		return nil, err
	}
	return append(mldsaSignature, Marshal(struct{ R, S *big.Int }{r, s})...), nil
}

func verifyCompositeP384(k *CompositePublicKey, message, ctx, sig []byte) error {
	const maxECDSASignatureSize = 2 * (4 + 49)
	n := k.params.mldsa.SignatureSize()
	if k.ecdsa == nil || len(sig) <= n || len(sig) > n+maxECDSASignatureSize {
		return errors.New("ssh: signature did not verify")
	}
	m, err := k.params.message(message, ctx)
	if err != nil {
		return err
	}
	var pair struct{ R, S *big.Int }
	if err := Unmarshal(sig[n:], &pair); err != nil || pair.R == nil || pair.S == nil ||
		!bytes.Equal(Marshal(pair), sig[n:]) {
		return errors.New("ssh: signature did not verify")
	}
	mldsaErr := mldsa.Verify(k.mldsa, m, sig[:n], &mldsa.Options{Context: k.params.label})
	digest := sha512.Sum384(m)
	ecdsaOK := ecdsa.Verify(k.ecdsa, digest[:], pair.R, pair.S)
	if mldsaErr != nil || !ecdsaOK {
		return errors.New("ssh: signature did not verify")
	}
	return nil
}
