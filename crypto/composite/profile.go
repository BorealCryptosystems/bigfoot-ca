// Package composite implements the RFC 10073 Composite ML-DSA signature
// profiles and their PKIX DER encodings.
package composite

import (
	"crypto"
	"crypto/elliptic"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/internal/sigprofile"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

// Profile identifies a complete suite, including the prehash, label and
// traditional signature parameters. Values are the final RFC 10073 OID arcs.
type Profile uint8

const (
	MLDSA44RSA2048PSS Profile = 37 + iota
	MLDSA44RSA2048PKCS15
	MLDSA44Ed25519
	MLDSA44P256
	MLDSA65RSA3072PSS
	MLDSA65RSA3072PKCS15
	MLDSA65RSA4096PSS
	MLDSA65RSA4096PKCS15
	MLDSA65P256
	MLDSA65P384
	MLDSA65BrainpoolP256
	MLDSA65Ed25519
	MLDSA87P384
	MLDSA87BrainpoolP384
	MLDSA87Ed448
	MLDSA87RSA3072PSS
	MLDSA87RSA4096PSS
	MLDSA87P521
)

var ErrProfile = errors.New("unsupported composite signature profile")

const prefix = "CompositeAlgorithmSignatures2025"

type traditionalKind uint8

const (
	tradPSS traditionalKind = iota + 1
	tradPKCS15
	tradEd25519
	tradECDSA
	tradBrainpool
	tradEd448
)

type profileSpec struct {
	label      string
	parameters mldsa.Parameters
	publicSize int
	sigSize    int
	kind       traditionalKind
	bits       int
	hash       crypto.Hash
}

// The label is used verbatim in both the representative and ML-DSA context.
// RFC 10073 section 6 shortens brainpoolP256r1 and brainpoolP384r1 there.
func (p Profile) spec() (profileSpec, error) {
	s := profileSpec{label: sigprofile.Label(int(p))}
	switch {
	case p >= MLDSA44RSA2048PSS && p <= MLDSA44P256:
		s.parameters = mldsa.MLDSA44()
		s.publicSize = mldsa.MLDSA44PublicKeySize
		s.sigSize = mldsa.MLDSA44SignatureSize
	case p >= MLDSA65RSA3072PSS && p <= MLDSA65Ed25519:
		s.parameters = mldsa.MLDSA65()
		s.publicSize = mldsa.MLDSA65PublicKeySize
		s.sigSize = mldsa.MLDSA65SignatureSize
	case p >= MLDSA87P384 && p <= MLDSA87P521:
		s.parameters = mldsa.MLDSA87()
		s.publicSize = mldsa.MLDSA87PublicKeySize
		s.sigSize = mldsa.MLDSA87SignatureSize
	default:
		return profileSpec{}, ErrProfile
	}
	switch p {
	case MLDSA44RSA2048PSS:
		s.kind, s.bits = tradPSS, 2048
	case MLDSA44RSA2048PKCS15:
		s.kind, s.bits = tradPKCS15, 2048
	case MLDSA44Ed25519:
		s.kind = tradEd25519
	case MLDSA44P256:
		s.kind, s.bits = tradECDSA, 256
	case MLDSA65RSA3072PSS:
		s.kind, s.bits = tradPSS, 3072
	case MLDSA65RSA3072PKCS15:
		s.kind, s.bits = tradPKCS15, 3072
	case MLDSA65RSA4096PSS:
		s.kind, s.bits = tradPSS, 4096
	case MLDSA65RSA4096PKCS15:
		s.kind, s.bits = tradPKCS15, 4096
	case MLDSA65P256:
		s.kind, s.bits = tradECDSA, 256
	case MLDSA65P384:
		s.kind, s.bits = tradECDSA, 384
	case MLDSA65BrainpoolP256:
		s.kind, s.bits = tradBrainpool, 256
	case MLDSA65Ed25519:
		s.kind = tradEd25519
	case MLDSA87P384:
		s.kind, s.bits = tradECDSA, 384
	case MLDSA87BrainpoolP384:
		s.kind, s.bits = tradBrainpool, 384
	case MLDSA87Ed448:
		s.kind = tradEd448
	case MLDSA87RSA3072PSS:
		s.kind, s.bits = tradPSS, 3072
	case MLDSA87RSA4096PSS:
		s.kind, s.bits = tradPSS, 4096
	case MLDSA87P521:
		s.kind, s.bits = tradECDSA, 521
	default:
		return profileSpec{}, ErrProfile
	}
	// This is the traditional component's digest, independent of the
	// composite prehash. Pure EdDSA signs the representative directly.
	switch s.bits {
	case 256, 2048, 3072:
		s.hash = crypto.SHA256
	case 384, 4096:
		s.hash = crypto.SHA384
	case 521:
		s.hash = crypto.SHA512
	}
	return s, nil
}

func (s profileSpec) curve() elliptic.Curve {
	if s.kind != tradECDSA {
		return nil
	}
	switch s.bits {
	case 256:
		return elliptic.P256()
	case 384:
		return elliptic.P384()
	case 521:
		return elliptic.P521()
	}
	return nil
}

func (s profileSpec) order() *big.Int {
	if curve := s.curve(); curve != nil {
		return curve.Params().N
	}
	// Public subgroup orders from RFC 5639 sections 3.4 and 3.6.
	if s.kind == tradBrainpool {
		switch s.bits {
		case 256:
			q, _ := new(big.Int).SetString("A9FB57DBA1EEA9BC3E660A909D838D718C397AA3B561A6F7901E0E82974856A7", 16)
			return q
		case 384:
			q, _ := new(big.Int).SetString("8CB91E82A3386D280F5D6F7E50E641DF152F7109ED5456B31F166E6CAC0425A7CF3AB6AF6B7FC3103B883202E9046565", 16)
			return q
		}
	}
	return nil
}

func (s profileSpec) maxTraditionalSignature() int {
	switch s.kind {
	case tradEd25519:
		return 64
	case tradEd448:
		return 114
	case tradPSS, tradPKCS15:
		return s.bits / 8
	case tradECDSA, tradBrainpool:
		// Two positive DER INTEGERs, including a possible leading sign octet.
		// P-521 uses at most 66 octets and a long-form SEQUENCE length.
		return derTLVSize(2 * derTLVSize(s.bits/8+1))
	}
	return 0
}

// Profiles returns the registered profiles in OID order. Availability in
// this binary is separate from registry membership and provider admission.
func Profiles() []Profile {
	out := make([]Profile, 0, 18)
	for p := MLDSA44RSA2048PSS; p <= MLDSA87P521; p++ {
		out = append(out, p)
	}
	return out
}

// Available reports compiled software support. It does not probe a KMS
// or guarantee that the active OpenSSL provider permits a specific group.
func (p Profile) Available() bool {
	return mldsa.Supported && sigprofile.Compiled(int(p))
}

// OID returns a fresh algorithm identifier. Parameters must be absent in DER.
func (p Profile) OID() (asn1.ObjectIdentifier, error) {
	if _, err := p.spec(); err != nil {
		return nil, err
	}
	return asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, int(p)}, nil
}

// ProfileFromOID accepts exactly the RFC 10073 algorithm identifiers.
func ProfileFromOID(oid asn1.ObjectIdentifier) (Profile, error) {
	if !IsRFC10073OID(oid) {
		return 0, ErrProfile
	}
	return Profile(oid[8]), nil
}

// IsRFC10073OID distinguishes signature profiles from adjacent PKIX arcs.
func IsRFC10073OID(oid asn1.ObjectIdentifier) bool {
	return len(oid) == 9 && oid[0] == 1 && oid[1] == 3 &&
		oid[2] == 6 && oid[3] == 1 && oid[4] == 5 &&
		oid[5] == 5 && oid[6] == 7 && oid[7] == 6 &&
		oid[8] >= 37 && oid[8] <= 54
}

// HasRFC10073CertificateSignature detects an RFC 10073 signature.
func HasRFC10073CertificateSignature(raw []byte) bool {
	var certificate struct {
		TBS       asn1.RawValue
		Signature pkix.AlgorithmIdentifier
		Value     asn1.BitString
	}
	rest, err := asn1.Unmarshal(raw, &certificate)
	return err == nil && len(rest) == 0 && IsRFC10073OID(certificate.Signature.Algorithm)
}

// Name is the RFC 10073 algorithm identifier name.
func (p Profile) Name() (string, error) {
	name := sigprofile.Name(int(p))
	if name == "" {
		return "", ErrProfile
	}
	return name, nil
}

// ProfileFromName requires an exact match for the registered name.
func ProfileFromName(name string) (Profile, error) {
	arc := sigprofile.Arc(name)
	if arc == 0 {
		return 0, ErrProfile
	}
	return Profile(arc), nil
}
