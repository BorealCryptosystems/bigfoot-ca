package x509util

import (
	"crypto/x509"
	"encoding/asn1"
	"errors"
)

// ParseRevocationList parses one complete DER-encoded CRL. It returns an error
// for invalid DER or trailing data before delegating the CRL content and
// signature algorithm to crypto/x509. Parsing does not verify the signature;
// callers must check it against the expected issuer. The caller must also
// enforce an input size limit appropriate to its trust boundary.
func ParseRevocationList(der []byte) (*x509.RevocationList, error) {
	var object asn1.RawValue
	rest, err := asn1.Unmarshal(der, &object)
	if err != nil {
		return nil, err
	}
	if len(rest) != 0 || object.Class != asn1.ClassUniversal ||
		object.Tag != asn1.TagSequence || !object.IsCompound {
		return nil, errors.New("invalid CRL: expected one complete DER sequence")
	}
	return x509.ParseRevocationList(der)
}
