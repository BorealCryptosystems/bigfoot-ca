package composite

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

// CreateRevocationList directly builds and signs the final TBSCertList. The
// issuer certificate and private key must refer to the same composite key.
func CreateRevocationList(template *x509.RevocationList, issuerCertificate *x509.Certificate, issuer *PrivateKey, limits DERLimits) ([]byte, error) {
	return createRevocationList(template, issuerCertificate, privateSigner(issuer), limits)
}

func createRevocationList(template *x509.RevocationList, issuerCertificate *x509.Certificate, issuer compositeSigner, limits DERLimits) ([]byte, error) {
	if !mldsa.Supported {
		return nil, capability.ToolchainUnavailable()
	}
	if issuerCertificate == nil || issuer == nil {
		return nil, ErrDER
	}
	if err := requireIssuerKey(issuerCertificate, issuer, limits); err != nil {
		return nil, err
	}
	if issuerCertificate.KeyUsage&x509.KeyUsageCRLSign == 0 ||
		len(issuerCertificate.SubjectKeyId) == 0 {
		return nil, ErrDER
	}
	issuerName, err := marshalName(issuerCertificate.RawSubject, issuerCertificate.Subject, limits)
	if err != nil {
		return nil, err
	}
	return createRevocationListWithIssuer(template, issuerName, issuerCertificate.SubjectKeyId, issuer, limits)
}

// CreateRevocationListFromIssuer accepts a fork certificate even if Go X.509
// cannot decode one of its otherwise valid extension identifiers.
func CreateRevocationListFromIssuer(template *x509.RevocationList, certificate *Certificate, issuer *PrivateKey, limits DERLimits) ([]byte, error) {
	return createRevocationListFromIssuer(template, certificate, privateSigner(issuer), limits)
}

func createRevocationListFromIssuer(template *x509.RevocationList, certificate *Certificate, issuer compositeSigner, limits DERLimits) ([]byte, error) {
	if !mldsa.Supported {
		return nil, capability.ToolchainUnavailable()
	}
	if certificate == nil || issuer == nil {
		return nil, ErrDER
	}
	if limits.check(len(certificate.rawDER)) != nil || len(certificate.extensions) > limits.MaxElements {
		return nil, ErrDER
	}
	public, err := issuer.PublicKey()
	if err != nil || certificate.SubjectPublicKey().Profile() != issuer.Profile() ||
		!bytes.Equal(certificate.SubjectPublicKey().Bytes(), public.Bytes()) {
		return nil, ErrKey
	}
	if !certificateMaySignCRL(certificate) {
		return nil, ErrDER
	}
	subjectKeyID, err := certificateSubjectKeyID(certificate, limits)
	if err != nil || len(subjectKeyID) == 0 {
		return nil, ErrDER
	}
	return createRevocationListWithIssuer(template, certificate.SubjectDER(), subjectKeyID, issuer, limits)
}

func createRevocationListWithIssuer(template *x509.RevocationList, issuerName, issuerKeyID []byte, issuer compositeSigner, limits DERLimits) ([]byte, error) {
	if issuer == nil {
		return nil, ErrDER
	}
	algorithm, err := algorithmDER(issuer.Profile())
	if err != nil {
		return nil, err
	}
	tbs, err := buildRevocationListTBS(template, issuerName, issuerKeyID, algorithm, limits)
	if err != nil {
		return nil, err
	}
	return marshalRevocationList(tbs, issuer, limits)
}

// buildRevocationListTBS owns the neutral RFC 5280 fields for composite and
// SLH-DSA profiles. The caller supplies the exact algorithm identifier and
// signs the returned TBS with its own profile-bound signer.
func buildRevocationListTBS(template *x509.RevocationList, issuerName,
	issuerKeyID, algorithm []byte, limits DERLimits,
) ([]byte, error) {
	if template == nil || template.SignatureAlgorithm != x509.UnknownSignatureAlgorithm ||
		limits.check(0) != nil || limits.check(len(issuerKeyID)) != nil ||
		validateDER(issuerName, limits) != nil || validateName(issuerName) != nil ||
		validateDER(algorithm, limits) != nil ||
		template.Number == nil || template.Number.Sign() < 0 ||
		template.ThisUpdate.IsZero() || template.NextUpdate.IsZero() ||
		template.NextUpdate.Before(template.ThisUpdate) {
		return nil, ErrDER
	}
	if template.Number.BitLen() > 159 {
		return nil, ErrDER
	}
	thisUpdate, err := marshalTime(template.ThisUpdate, limits)
	if err != nil {
		return nil, err
	}
	nextUpdate, err := marshalTime(template.NextUpdate, limits)
	if err != nil {
		return nil, err
	}
	numberDER, err := asn1.Marshal(template.Number)
	if err != nil || limits.check(len(numberDER)) != nil {
		return nil, ErrDER
	}
	aki, err := boundedSequence(limits, wrapDER(0x80, issuerKeyID))
	if err != nil {
		return nil, err
	}
	extensions := []pkix.Extension{
		{Id: asn1.ObjectIdentifier{2, 5, 29, 35}, Value: aki},
		{Id: asn1.ObjectIdentifier{2, 5, 29, 20}, Value: numberDER},
	}
	if len(template.ExtraExtensions) > limits.MaxElements-len(extensions) {
		return nil, ErrDER
	}
	extensions = append(extensions, template.ExtraExtensions...)
	extensionDER, err := marshalExtensions(extensions, limits)
	if err != nil {
		return nil, err
	}
	if validateExtensions(extensionDER) != nil {
		return nil, ErrDER
	}
	parts := [][]byte{
		[]byte{0x02, 0x01, 0x01},
		algorithm,
		issuerName,
		thisUpdate,
		nextUpdate,
	}
	entries, err := marshalRevokedEntries(template, limits)
	if err != nil {
		return nil, err
	}
	if len(entries) != 0 {
		parts = append(parts, entries)
	}
	parts = append(parts, wrapDER(0xa0, extensionDER))
	tbs, err := boundedSequence(limits, parts...)
	if err != nil {
		return nil, err
	}
	return tbs, nil
}

func marshalTime(value time.Time, limits DERLimits) ([]byte, error) {
	if value.IsZero() {
		return nil, ErrDER
	}
	der, err := asn1.Marshal(value.UTC())
	if err != nil || limits.check(len(der)) != nil {
		return nil, ErrDER
	}
	return der, nil
}

func marshalRevokedEntries(template *x509.RevocationList, limits DERLimits) ([]byte, error) {
	if len(template.RevokedCertificateEntries) != 0 && len(template.RevokedCertificates) != 0 {
		return nil, ErrDER
	}
	if len(template.RevokedCertificateEntries)+len(template.RevokedCertificates) > limits.MaxElements {
		return nil, ErrDER
	}
	var entries [][]byte
	entrySize := 0
	if len(template.RevokedCertificateEntries) != 0 || len(template.RevokedCertificates) == 0 {
		for _, entry := range template.RevokedCertificateEntries {
			if entry.SerialNumber == nil || entry.RevocationTime.IsZero() {
				return nil, ErrDER
			}
			if entry.ReasonCode < 0 || entry.ReasonCode == 7 || entry.ReasonCode > 10 {
				return nil, ErrDER
			}
			if hasExtension(entry.ExtraExtensions, asn1.ObjectIdentifier{2, 5, 29, 21}) {
				return nil, ErrDER
			}
			if len(entry.ExtraExtensions) >= limits.MaxElements {
				return nil, ErrDER
			}
			extensions := entry.ExtraExtensions
			if entry.ReasonCode != 0 {
				reason, err := asn1.Marshal(asn1.Enumerated(entry.ReasonCode))
				if err != nil {
					return nil, ErrDER
				}
				extensions = append([]pkix.Extension(nil), extensions...)
				extensions = append(extensions, pkix.Extension{
					Id: asn1.ObjectIdentifier{2, 5, 29, 21}, Value: reason,
				})
			}
			encoded, err := marshalRevokedEntry(entry.SerialNumber, entry.RevocationTime, extensions, limits)
			if err != nil {
				return nil, err
			}
			if err := appendBounded(&entries, &entrySize, encoded, limits); err != nil {
				return nil, err
			}
		}
	} else {
		for _, entry := range template.RevokedCertificates {
			encoded, err := marshalRevokedEntry(entry.SerialNumber, entry.RevocationTime, entry.Extensions, limits)
			if err != nil {
				return nil, err
			}
			if err := appendBounded(&entries, &entrySize, encoded, limits); err != nil {
				return nil, err
			}
		}
	}
	if len(entries) == 0 {
		return nil, nil
	}
	return boundedSequence(limits, entries...)
}

func marshalRevokedEntry(serial *big.Int, revokedAt time.Time, extensions []pkix.Extension, limits DERLimits) ([]byte, error) {
	if serial == nil || serial.Sign() <= 0 || serial.BitLen() > 159 || revokedAt.IsZero() ||
		limits.check((serial.BitLen()+7)/8+1) != nil || len(extensions) > limits.MaxElements {
		return nil, ErrDER
	}
	serialDER, err := asn1.Marshal(serial)
	if err != nil || limits.check(len(serialDER)) != nil {
		return nil, ErrDER
	}
	timeDER, err := marshalTime(revokedAt, limits)
	if err != nil {
		return nil, err
	}
	parts := [][]byte{serialDER, timeDER}
	if len(extensions) != 0 {
		encoded, err := marshalExtensions(extensions, limits)
		if err != nil || validateExtensions(encoded) != nil {
			return nil, ErrDER
		}
		parts = append(parts, encoded)
	}
	return boundedSequence(limits, parts...)
}
