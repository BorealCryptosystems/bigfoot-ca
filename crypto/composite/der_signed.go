package composite

import (
	"bytes"
	"crypto/x509"
	"fmt"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

// signedDER is the exact three-field envelope shared by the three public
// object types. CSR and certificate carry different private markers; the
// revocation list has a different shape.
type signedDER struct {
	rawDER    []byte
	tbs       []byte
	profile   Profile
	signature []byte
}

func (signed *signedDER) RawDER() []byte {
	if signed == nil {
		return nil
	}
	return append([]byte(nil), signed.rawDER...)
}

func (signed *signedDER) TBS() []byte {
	if signed == nil {
		return nil
	}
	return append([]byte(nil), signed.tbs...)
}

func (signed *signedDER) Profile() Profile {
	if signed == nil {
		return 0
	}
	return signed.profile
}

func (signed *signedDER) Signature() []byte {
	if signed == nil {
		return nil
	}
	return append([]byte(nil), signed.signature...)
}

// VerifySignature verifies both component signatures over the preserved TBS.
// It does not validate issuer authorization, certificate paths or revocation.
func (signed *signedDER) VerifySignature(issuer *PublicKey) error {
	if signed == nil || issuer == nil || signed.profile != issuer.Profile() {
		return ErrSignature
	}
	return Verify(issuer, signed.tbs, signed.signature, nil)
}

func parseSignedDER(der []byte, limits DERLimits) (*signedDER, error) {
	if err := validateDER(der, limits); err != nil {
		return nil, err
	}
	parts, err := splitSequence(der)
	if err != nil || len(parts) != 3 || parts[0].tag != 0x30 {
		return nil, ErrDER
	}
	profile, err := parseAlgorithm(parts[1].full)
	if err != nil {
		return nil, err
	}
	signature, err := parseAlignedBits(parts[2])
	if err != nil || validateSignature(profile, signature) != nil {
		return nil, ErrDER
	}
	return &signedDER{
		rawDER:    append([]byte(nil), der...),
		tbs:       append([]byte(nil), parts[0].full...),
		profile:   profile,
		signature: signature,
	}, nil
}

func signTBS(tbs []byte, signer compositeSigner, limits DERLimits) ([]byte, error) {
	return signTBSWithPreSign(tbs, signer, limits, nil)
}

func signTBSWithPreSign(tbs []byte, signer compositeSigner, limits DERLimits,
	beforeSign func(leafDERUpperBound int) error,
) ([]byte, error) {
	if !mldsa.Supported {
		return nil, capability.ToolchainUnavailable()
	}
	if signer == nil {
		return nil, ErrKey
	}
	if err := validateDER(tbs, limits); err != nil {
		return nil, err
	}
	algorithm, err := algorithmDER(signer.Profile())
	if err != nil {
		return nil, err
	}
	// Account for the complete signed envelope before the private key is used.
	count := 1 // outer SEQUENCE
	if validateElements(tbs, 2, limits, &count, true) != nil ||
		validateElements(algorithm, 2, limits, &count, true) != nil ||
		validateElements([]byte{0x03, 0x02, 0, 0}, 2, limits, &count, true) != nil {
		return nil, ErrDER
	}
	spec, err := signer.Profile().spec()
	if err != nil {
		return nil, err
	}
	traditionalMax := 64
	if signer.Profile() != MLDSA44Ed25519 {
		// ECDSA INTEGER values vary in length. Reserve the maximum DER
		// encoding of two positive scalars before invoking the signer.
		traditionalMax = 2*spec.curveBytes + 8
	}
	bitStringSize := derTLVSize(1 + spec.sigSize + traditionalMax)
	if bitStringSize > limits.MaxBytes || len(algorithm) > limits.MaxBytes-bitStringSize ||
		len(tbs) > limits.MaxBytes-bitStringSize-len(algorithm) ||
		derTLVSize(len(tbs)+len(algorithm)+bitStringSize) > limits.MaxBytes {
		return nil, ErrDER
	}
	if beforeSign != nil {
		upperDER := derTLVSize(len(tbs) + len(algorithm) + bitStringSize)
		if err := beforeSign(upperDER); err != nil {
			return nil, err
		}
	}
	signature, err := signer.Sign(tbs, nil)
	if err != nil {
		return nil, fmt.Errorf("sign composite TBS: %w", err)
	}
	if validateSignature(signer.Profile(), signature) != nil {
		return nil, ErrDER
	}
	public, err := signer.PublicKey()
	if err != nil || Verify(public, tbs, signature, nil) != nil {
		return nil, ErrSignature
	}
	der, err := sequence(tbs, algorithm, bitString(signature))
	if err != nil || validateDER(der, limits) != nil {
		return nil, ErrDER
	}
	return der, nil
}

// CertificateRequest contains a parsed PKCS#10 request and its original DER.
// Signature verification is separate, using Verify with the embedded key.
type CertificateRequest struct {
	signedDER
	subjectPublicKey *PublicKey
	attributes       []DERAttribute
	extensions       []DERExtension
	marker           csrMarker
}

type csrMarker struct{}

func (request *CertificateRequest) SubjectPublicKey() *PublicKey {
	if request == nil {
		return nil
	}
	return request.subjectPublicKey
}

// Attributes returns every signed PKCS#10 attribute and all of its values.
func (request *CertificateRequest) Attributes() []DERAttribute {
	if request == nil {
		return nil
	}
	return copyAttributes(request.attributes)
}

// Extensions returns every extension in the signed extensionRequest attribute.
func (request *CertificateRequest) Extensions() []DERExtension {
	if request == nil {
		return nil
	}
	return copyExtensions(request.extensions)
}

func (request *CertificateRequest) Metadata() (*x509.CertificateRequest, error) {
	if request == nil {
		return nil, ErrDER
	}
	for _, attribute := range request.attributes {
		if !bytes.Equal(attribute.OID, extensionRequestOID) {
			return nil, ErrDER
		}
	}
	return x509.ParseCertificateRequest(request.rawDER)
}

// MarshalCertificateRequest signs a validated CertificationRequestInfo. Its
// SPKI must match the signer; the application context is empty for PKIX.
func MarshalCertificateRequest(info []byte, signer *PrivateKey, limits DERLimits) ([]byte, error) {
	return marshalCertificateRequest(info, privateSigner(signer), limits)
}

func marshalCertificateRequest(info []byte, signer compositeSigner, limits DERLimits) ([]byte, error) {
	if !mldsa.Supported {
		return nil, capability.ToolchainUnavailable()
	}
	if signer == nil || validateDER(info, limits) != nil {
		return nil, ErrDER
	}
	parts, err := splitSequence(info)
	if err != nil || len(parts) != 4 || parts[1].tag != 0x30 || parts[3].tag != 0xa0 ||
		validateCSRAttributes(parts[3].value) != nil || validateName(parts[1].full) != nil {
		return nil, ErrDER
	}
	if _, err := parseVersion(parts[0], 0); err != nil {
		return nil, err
	}
	spki, err := ParseSubjectPublicKeyInfo(parts[2].full, limits)
	if err != nil || spki.Profile() != signer.Profile() {
		return nil, ErrDER
	}
	public, err := signer.PublicKey()
	if err != nil || !bytes.Equal(public.Bytes(), spki.Key().Bytes()) {
		return nil, ErrKey
	}
	der, err := signTBS(info, signer, limits)
	if err != nil {
		return nil, err
	}
	if _, err := ParseCertificateRequest(der, limits); err != nil {
		return nil, err
	}
	return der, nil
}

func ParseCertificateRequest(der []byte, limits DERLimits) (*CertificateRequest, error) {
	if !mldsa.Supported {
		return nil, capability.ToolchainUnavailable()
	}
	signed, err := parseSignedDER(der, limits)
	if err != nil {
		return nil, err
	}
	parts, err := splitSequence(signed.tbs)
	if err != nil || len(parts) != 4 || parts[1].tag != 0x30 || parts[3].tag != 0xa0 ||
		validateCSRAttributes(parts[3].value) != nil || validateName(parts[1].full) != nil {
		return nil, ErrDER
	}
	if _, err := parseVersion(parts[0], 0); err != nil {
		return nil, err
	}
	spki, err := ParseSubjectPublicKeyInfo(parts[2].full, limits)
	if err != nil || spki.Profile() != signed.profile {
		return nil, ErrDER
	}
	attributes, extensions, err := parseCSRAttributes(parts[3].value)
	if err != nil {
		return nil, err
	}
	return &CertificateRequest{
		signedDER:        *signed,
		subjectPublicKey: spki.Key(),
		attributes:       attributes,
		extensions:       extensions,
	}, nil
}

// Certificate retains a composite subject key and the original TBS.
type Certificate struct {
	signedDER
	subjectPublicKey *PublicKey
	extensions       []DERExtension
	issuerUniqueID   []byte
	subjectUniqueID  []byte
	marker           certificateMarker
}

type certificateMarker struct{}

func (certificate *Certificate) SubjectPublicKey() *PublicKey {
	if certificate == nil {
		return nil
	}
	return certificate.subjectPublicKey
}

// Extensions returns the complete certificate extension list without an OID
// conversion through encoding/asn1.ObjectIdentifier.
func (certificate *Certificate) Extensions() []DERExtension {
	if certificate == nil {
		return nil
	}
	return copyExtensions(certificate.extensions)
}

func (certificate *Certificate) Metadata() (*x509.Certificate, error) {
	if certificate == nil {
		return nil, ErrDER
	}
	if len(certificate.issuerUniqueID) != 0 || len(certificate.subjectUniqueID) != 0 {
		return nil, ErrDER
	}
	return x509.ParseCertificate(certificate.rawDER)
}

// IssuerUniqueIDDER and SubjectUniqueIDDER return complete IMPLICIT BIT STRING
// elements from the signed certificate. Each call returns an independent copy.
func (certificate *Certificate) IssuerUniqueIDDER() []byte {
	if certificate == nil {
		return nil
	}
	return bytes.Clone(certificate.issuerUniqueID)
}

func (certificate *Certificate) SubjectUniqueIDDER() []byte {
	if certificate == nil {
		return nil
	}
	return bytes.Clone(certificate.subjectUniqueID)
}

func certificateFields(tbs []byte, limits DERLimits) (Profile, *PublicKey, error) {
	parts, err := splitSequence(tbs)
	if err != nil || len(parts) < 7 || parts[0].tag != 0xa0 {
		return 0, nil, ErrDER
	}
	version, rest, err := readElement(parts[0].value)
	if err != nil || len(rest) != 0 || version.tag != 0x02 {
		return 0, nil, ErrDER
	}
	if _, err := parseVersion(version, 2); err != nil {
		return 0, nil, err
	}
	if !validCertificateSerial(parts[1]) || validateName(parts[3].full) != nil ||
		validateValidity(parts[4].full) != nil || validateName(parts[5].full) != nil {
		return 0, nil, ErrDER
	}
	profile, err := parseAlgorithm(parts[2].full)
	if err != nil {
		return 0, nil, err
	}
	spki, err := ParseSubjectPublicKeyInfo(parts[6].full, limits)
	if err != nil || spki.Profile() != profile {
		return 0, nil, ErrDER
	}
	if err := validateCertificateTail(parts[7:]); err != nil {
		return 0, nil, err
	}
	return profile, spki.Key(), nil
}

func validateCertificateTail(parts []derElement) error {
	last := byte(0x80)
	for _, part := range parts {
		if part.tag != 0x81 && part.tag != 0x82 && part.tag != 0xa3 {
			return ErrDER
		}
		if part.tag <= last {
			return ErrDER
		}
		if part.tag == 0xa3 {
			inner, rest, err := readElement(part.value)
			if err != nil || len(rest) != 0 || inner.tag != 0x30 || validateExtensions(inner.full) != nil {
				return ErrDER
			}
		} else if err := validateImplicitBits(part.value); err != nil {
			return err
		}
		last = part.tag
	}
	return nil
}

// MarshalCertificate signs a complete TBSCertificate with the selected
// composite issuer. It does not establish chain trust or CA authorization.
func MarshalCertificate(tbs []byte, issuer *PrivateKey, limits DERLimits) ([]byte, error) {
	return marshalCertificate(tbs, privateSigner(issuer), limits)
}

func marshalCertificate(tbs []byte, issuer compositeSigner, limits DERLimits) ([]byte, error) {
	return marshalCertificateWithPreSign(tbs, issuer, limits, nil)
}

func marshalCertificateWithPreSign(tbs []byte, issuer compositeSigner,
	limits DERLimits, beforeSign func(leafDERUpperBound int) error,
) ([]byte, error) {
	if !mldsa.Supported {
		return nil, capability.ToolchainUnavailable()
	}
	if issuer == nil || validateDER(tbs, limits) != nil {
		return nil, ErrDER
	}
	profile, _, err := certificateFields(tbs, limits)
	if err != nil || profile != issuer.Profile() {
		return nil, ErrDER
	}
	der, err := signTBSWithPreSign(tbs, issuer, limits, beforeSign)
	if err != nil {
		return nil, err
	}
	if _, err := ParseCertificate(der, limits); err != nil {
		return nil, err
	}
	return der, nil
}

func ParseCertificate(der []byte, limits DERLimits) (*Certificate, error) {
	if !mldsa.Supported {
		return nil, capability.ToolchainUnavailable()
	}
	signed, err := parseSignedDER(der, limits)
	if err != nil {
		return nil, err
	}
	profile, subjectKey, err := certificateFields(signed.tbs, limits)
	if err != nil || profile != signed.profile {
		return nil, ErrDER
	}
	parts, err := splitSequence(signed.tbs)
	if err != nil {
		return nil, err
	}
	extensions, err := parseCertificateExtensions(parts[7:])
	if err != nil {
		return nil, err
	}
	var issuerUniqueID, subjectUniqueID []byte
	for _, field := range parts[7:] {
		switch field.tag {
		case 0x81:
			issuerUniqueID = bytes.Clone(field.full)
		case 0x82:
			subjectUniqueID = bytes.Clone(field.full)
		}
	}
	return &Certificate{
		signedDER:        *signed,
		subjectPublicKey: subjectKey,
		extensions:       extensions,
		issuerUniqueID:   issuerUniqueID,
		subjectUniqueID:  subjectUniqueID,
	}, nil
}
