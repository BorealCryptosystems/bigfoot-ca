package composite

import (
	"bytes"
)

var subjectKeyIDExtensionOID = []byte{0x06, 0x03, 0x55, 0x1d, 0x0e}
var keyUsageExtensionOID = []byte{0x06, 0x03, 0x55, 0x1d, 0x0f}

func certificateSubjectKeyID(certificate *Certificate, limits DERLimits) ([]byte, error) {
	for _, extension := range certificate.extensions {
		if !bytes.Equal(extension.OID, subjectKeyIDExtensionOID) {
			continue
		}
		inner, rest, err := readElement(extension.Value)
		if err != nil || len(rest) != 0 || inner.tag != 0x04 ||
			limits.check(len(inner.value)) != nil {
			return nil, ErrDER
		}
		return bytes.Clone(inner.value), nil
	}
	return nil, nil
}

func certificateMaySignCRL(certificate *Certificate) bool {
	for _, extension := range certificate.extensions {
		if !bytes.Equal(extension.OID, keyUsageExtensionOID) {
			continue
		}
		bits, rest, err := readElement(extension.Value)
		return err == nil && len(rest) == 0 && bits.tag == 0x03 &&
			len(bits.value) >= 2 && validateImplicitBits(bits.value) == nil &&
			bits.value[1]&0x02 != 0
	}
	return false
}
