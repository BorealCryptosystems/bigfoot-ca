package composite

import "bytes"

// pathAuthorityKey identifies the certificate whose key signed a certificate
// or CRL. RFC 5280 permits a key identifier, an issuer/serial pair, or both.
type pathAuthorityKey struct {
	keyID      []byte
	certIssuer []byte
	certSerial []byte
}

func readPathAuthorityKey(der []byte, limits DERLimits) (pathAuthorityKey, error) {
	if validateDER(der, limits) != nil {
		return pathAuthorityKey{}, ErrChain
	}
	fields, err := splitSequence(der)
	if err != nil || len(fields) == 0 || len(fields) > 3 {
		return pathAuthorityKey{}, ErrChain
	}
	var key pathAuthorityKey
	previous := -1
	for _, field := range fields {
		order := -1
		switch field.tag {
		case 0x80:
			order = 0
			if len(field.value) == 0 {
				return pathAuthorityKey{}, ErrChain
			}
			key.keyID = bytes.Clone(field.value)
		case 0xa1:
			order = 1
			key.certIssuer, err = readCRLIssuerNames(field.value, limits)
		case 0x82:
			order = 2
			serial := wrapDER(0x02, field.value)
			item, rest, parseErr := readElement(serial)
			if parseErr != nil || len(rest) != 0 ||
				validateDER(serial, limits) != nil || !validCertificateSerial(item) {
				return pathAuthorityKey{}, ErrChain
			}
			key.certSerial = serial
		default:
			return pathAuthorityKey{}, ErrChain
		}
		if err != nil || order <= previous {
			return pathAuthorityKey{}, ErrChain
		}
		previous = order
	}
	if (len(key.certIssuer) == 0) != (len(key.certSerial) == 0) {
		return pathAuthorityKey{}, ErrChain
	}
	return key, nil
}

func (key pathAuthorityKey) matches(issuer pathCertificate) bool {
	if len(key.keyID) != 0 &&
		(len(issuer.subjectKeyID) == 0 || !bytes.Equal(key.keyID, issuer.subjectKeyID)) {
		return false
	}
	if len(key.certIssuer) != 0 &&
		(!pathDNEqual(key.certIssuer, issuer.issuer) ||
			!bytes.Equal(key.certSerial, issuer.serial)) {
		return false
	}
	return true
}
