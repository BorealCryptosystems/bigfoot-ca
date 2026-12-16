package composite

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

// CreateCertificateRequest encodes the signed request info directly from a
// Go X.509 template. It creates no auxiliary signing key or signature.
func CreateCertificateRequest(template *x509.CertificateRequest, signer *PrivateKey, limits DERLimits) ([]byte, error) {
	return createCertificateRequest(template, privateSigner(signer), limits)
}

func createCertificateRequest(template *x509.CertificateRequest, signer compositeSigner, limits DERLimits) ([]byte, error) {
	if !mldsa.Supported {
		return nil, capability.ToolchainUnavailable()
	}
	if template == nil || signer == nil || template.SignatureAlgorithm != x509.UnknownSignatureAlgorithm ||
		limits.check(0) != nil {
		return nil, ErrDER
	}
	public, err := signer.PublicKey()
	if err != nil {
		return nil, err
	}
	spki, err := MarshalSubjectPublicKeyInfo(public, limits)
	if err != nil {
		return nil, err
	}
	subject, err := marshalName(template.RawSubject, template.Subject, limits)
	if err != nil {
		return nil, err
	}
	attributes, err := marshalTemplateAttributes(template, limits)
	if err != nil {
		return nil, err
	}
	info, err := boundedSequence(limits, []byte{0x02, 0x01, 0x00}, subject, spki, attributes)
	if err != nil {
		return nil, err
	}
	return marshalCertificateRequest(info, signer, limits)
}

func marshalTemplateAttributes(template *x509.CertificateRequest, limits DERLimits) ([]byte, error) {
	if preflightTemplateValue(template.Attributes, limits) != nil {
		return nil, ErrDER
	}
	if len(template.Attributes)+len(template.ExtraExtensions)+len(template.DNSNames)+
		len(template.EmailAddresses)+len(template.IPAddresses)+len(template.URIs) > limits.MaxElements {
		return nil, ErrDER
	}
	extensions := append([]pkix.Extension(nil), template.ExtraExtensions...)
	if len(template.DNSNames)+len(template.EmailAddresses)+len(template.IPAddresses)+len(template.URIs) != 0 {
		sanOID := asn1.ObjectIdentifier{2, 5, 29, 17}
		if hasExtension(extensions, sanOID) {
			return nil, ErrDER
		}
		value, err := marshalGeneralNames(
			template.DNSNames,
			template.EmailAddresses,
			template.IPAddresses,
			template.URIs,
			limits,
		)
		if err != nil {
			return nil, err
		}
		extensions = append([]pkix.Extension{{Id: sanOID, Value: value}}, extensions...)
	}
	var parts [][]byte
	partSize := 0
	seenRequest := false
	for _, attribute := range template.Attributes {
		if _, err := oidContentLength(attribute.Type, limits); err != nil {
			return nil, err
		}
		if !attribute.Type.Equal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 14}) {
			der, err := asn1.Marshal(attribute)
			if err != nil || limits.check(len(der)) != nil {
				return nil, ErrDER
			}
			if err := appendBounded(&parts, &partSize, der, limits); err != nil {
				return nil, err
			}
			continue
		}
		if seenRequest || len(attribute.Value) != 1 {
			return nil, ErrDER
		}
		seenRequest = true
		var merged []pkix.Extension
		for _, pair := range attribute.Value[0] {
			value, ok := pair.Value.([]byte)
			if !ok || limits.check(len(value)) != nil {
				return nil, ErrDER
			}
			merged = append(merged, pkix.Extension{Id: pair.Type, Value: value})
		}
		for _, extension := range extensions {
			if hasExtension(merged, extension.Id) {
				return nil, ErrDER
			}
			merged = append(merged, extension)
		}
		der, err := marshalExtensionRequest(merged, limits)
		if err != nil {
			return nil, err
		}
		if err := appendBounded(&parts, &partSize, der, limits); err != nil {
			return nil, err
		}
	}
	if len(extensions) != 0 && !seenRequest {
		der, err := marshalExtensionRequest(extensions, limits)
		if err != nil {
			return nil, err
		}
		if err := appendBounded(&parts, &partSize, der, limits); err != nil {
			return nil, err
		}
	}
	set, err := sortedSet(parts, limits)
	if err != nil {
		return nil, err
	}
	set[0] = 0xa0
	field, rest, err := readElement(set)
	if err != nil || len(rest) != 0 || validateCSRAttributes(field.value) != nil {
		return nil, ErrDER
	}
	return set, nil
}

func marshalExtensionRequest(extensions []pkix.Extension, limits DERLimits) ([]byte, error) {
	value, err := marshalExtensions(extensions, limits)
	if err != nil {
		return nil, err
	}
	values := wrapDER(0x31, value)
	return boundedSequence(limits, bytes.Clone(extensionRequestOID), values)
}

func hasExtension(extensions []pkix.Extension, oid asn1.ObjectIdentifier) bool {
	for _, extension := range extensions {
		if extension.Id.Equal(oid) {
			return true
		}
	}
	return false
}
