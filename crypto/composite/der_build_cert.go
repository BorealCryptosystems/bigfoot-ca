package composite

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"io"
	"math/big"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/serialpolicy"
)

// CreateCertificate builds the final composite TBSCertificate directly. The
// issuer key signs only that TBS; no temporary classical key is generated.
func CreateCertificate(template, parent *x509.Certificate, subject *PublicKey, issuer *PrivateKey, limits DERLimits) ([]byte, error) {
	return createCertificate(template, parent, subject, privateSigner(issuer), limits)
}

func createCertificate(template, parent *x509.Certificate, subject *PublicKey, issuer compositeSigner, limits DERLimits) ([]byte, error) {
	if !mldsa.Supported {
		return nil, capability.ToolchainUnavailable()
	}
	var issuerName, parentSKI []byte
	if parent != nil {
		if err := requireIssuerKey(parent, issuer, limits); err != nil {
			return nil, err
		}
		var err error
		issuerName, err = marshalName(parent.RawSubject, parent.Subject, limits)
		if err != nil {
			return nil, err
		}
		parentSKI = parent.SubjectKeyId
	}
	return createCertificateWithIssuer(template, issuerName, parentSKI,
		subject, issuer, limits, nil)
}

// CreateCertificateFromIssuer accepts a parsed fork certificate as parent.
// This path remains available when Go X.509 cannot represent a valid OID in
// the parent certificate.
func CreateCertificateFromIssuer(template *x509.Certificate, parent *Certificate, subject *PublicKey, issuer *PrivateKey, limits DERLimits) ([]byte, error) {
	return createCertificateFromIssuer(template, parent, subject,
		privateSigner(issuer), limits, nil)
}

// CreateCertificateFromIssuerWithPreSign gives the caller the conservative
// complete leaf DER bound after TBS construction and before either component
// signs. An error from beforeSign prevents the private key from being used.
func CreateCertificateFromIssuerWithPreSign(template *x509.Certificate,
	parent *Certificate, subject *PublicKey, issuer *PrivateKey, limits DERLimits,
	beforeSign func(leafDERUpperBound int) error,
) ([]byte, error) {
	if beforeSign == nil {
		return nil, ErrKey
	}
	return createCertificateFromIssuer(template, parent, subject,
		privateSigner(issuer), limits, beforeSign)
}

func createCertificateFromIssuer(template *x509.Certificate, parent *Certificate,
	subject *PublicKey, issuer compositeSigner, limits DERLimits,
	beforeSign func(leafDERUpperBound int) error,
) ([]byte, error) {
	if !mldsa.Supported {
		return nil, capability.ToolchainUnavailable()
	}
	if parent == nil || issuer == nil {
		return nil, ErrKey
	}
	if limits.check(len(parent.rawDER)) != nil || len(parent.extensions) > limits.MaxElements {
		return nil, ErrDER
	}
	issuerPublic, err := issuer.PublicKey()
	if err != nil || parent.SubjectPublicKey().Profile() != issuer.Profile() ||
		!bytes.Equal(parent.SubjectPublicKey().Bytes(), issuerPublic.Bytes()) {
		return nil, ErrKey
	}
	parentSKI, err := certificateSubjectKeyID(parent, limits)
	if err != nil {
		return nil, err
	}
	return createCertificateWithIssuer(template, parent.SubjectDER(), parentSKI,
		subject, issuer, limits, beforeSign)
}

func createCertificateWithIssuer(template *x509.Certificate, issuerName, parentSKI []byte,
	subject *PublicKey, issuer compositeSigner, limits DERLimits,
	beforeSign func(leafDERUpperBound int) error,
) ([]byte, error) {
	if !mldsa.Supported {
		return nil, capability.ToolchainUnavailable()
	}
	if template == nil || subject == nil || issuer == nil ||
		template.SignatureAlgorithm != x509.UnknownSignatureAlgorithm ||
		template.IsCA && !template.BasicConstraintsValid ||
		limits.check(0) != nil {
		return nil, ErrDER
	}
	if issuerName == nil {
		issuerPublic, err := issuer.PublicKey()
		if err != nil || subject.Profile() != issuer.Profile() || !bytes.Equal(subject.Bytes(), issuerPublic.Bytes()) {
			return nil, ErrKey
		}
	}
	spki, err := MarshalSubjectPublicKeyInfo(subject, limits)
	if err != nil {
		return nil, err
	}
	subjectName, err := marshalName(template.RawSubject, template.Subject, limits)
	if err != nil {
		return nil, err
	}
	if issuerName == nil {
		issuerName = subjectName
	} else if validateDER(issuerName, limits) != nil || validateName(issuerName) != nil {
		return nil, ErrDER
	}
	serial, err := certificateSerial(template.SerialNumber, limits)
	if err != nil {
		return nil, err
	}
	algorithm, err := algorithmDER(issuer.Profile())
	if err != nil {
		return nil, err
	}
	validity, err := marshalValidity(template.NotBefore, template.NotAfter, limits)
	if err != nil {
		return nil, err
	}
	subjectKeyID := template.SubjectKeyId
	if len(subjectKeyID) == 0 && template.IsCA {
		hash := sha256.Sum256(subject.Bytes())
		subjectKeyID = hash[:20]
	}
	authorityKeyID := template.AuthorityKeyId
	if !bytes.Equal(issuerName, subjectName) && len(parentSKI) > 0 {
		authorityKeyID = parentSKI
	}
	if limits.check(len(subjectKeyID)) != nil || limits.check(len(authorityKeyID)) != nil {
		return nil, ErrDER
	}
	extensions, err := buildCertificateExtensions(
		template,
		bytes.Equal(subjectName, []byte{0x30, 0x00}),
		subjectKeyID,
		authorityKeyID,
		limits,
	)
	if err != nil {
		return nil, err
	}
	parts := [][]byte{
		[]byte{0xa0, 0x03, 0x02, 0x01, 0x02},
		serial,
		algorithm,
		issuerName,
		validity,
		subjectName,
		spki,
	}
	if len(extensions) != 0 {
		if derTLVSize(len(extensions)) > limits.MaxBytes {
			return nil, ErrDER
		}
		parts = append(parts, wrapDER(0xa3, extensions))
	}
	tbs, err := boundedSequence(limits, parts...)
	if err != nil {
		return nil, err
	}
	return marshalCertificateWithPreSign(tbs, issuer, limits, beforeSign)
}

func certificateSerial(number *big.Int, limits DERLimits) ([]byte, error) {
	return certificateSerialWithReader(number, limits, rand.Reader)
}

func certificateSerialWithReader(number *big.Int, limits DERLimits, reader io.Reader) ([]byte, error) {
	if number == nil {
		// A bounded retry excludes the SQL finalization interval even if a
		// faulty entropy source keeps returning values from that interval.
		for attempt := 0; attempt < 16; attempt++ {
			var random [20]byte
			if _, err := io.ReadFull(reader, random[:]); err != nil {
				return nil, err
			}
			random[0] &= 0x7f
			number = new(big.Int).SetBytes(random[:])
			if number.Sign() == 0 {
				number.SetInt64(1)
			}
			if !serialpolicy.ReservedClassicSQL(number) {
				break
			}
		}
		if serialpolicy.ReservedClassicSQL(number) {
			return nil, ErrDER
		}
	}
	if number.Sign() <= 0 || number.BitLen() > 159 ||
		limits.check((number.BitLen()+7)/8+1) != nil {
		return nil, ErrDER
	}
	der, err := asn1.Marshal(number)
	if err != nil || limits.check(len(der)) != nil {
		return nil, ErrDER
	}
	return der, nil
}

func marshalValidity(notBefore, notAfter time.Time, limits DERLimits) ([]byte, error) {
	if notBefore.IsZero() || notAfter.IsZero() || notAfter.Before(notBefore) {
		return nil, ErrDER
	}
	begin, err := asn1.Marshal(notBefore.UTC())
	if err != nil {
		return nil, ErrDER
	}
	end, err := asn1.Marshal(notAfter.UTC())
	if err != nil {
		return nil, ErrDER
	}
	return boundedSequence(limits, begin, end)
}
