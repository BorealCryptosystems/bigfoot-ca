//go:build go1.27

package mldsa

import (
	"crypto/subtle"
	"crypto/x509"
	"encoding/asn1"
	"errors"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

const maxExpandedPKCS8DER = 8192

var errInvalidExpandedPKCS8 = errors.New("invalid ML-DSA PKCS#8 private key")

// ParsePKCS8PrivateKey delegates known keys and the recommended ML-DSA seed
// form to Go. It additionally accepts RFC 9881 expandedKey and both forms.
func ParsePKCS8PrivateKey(der []byte) (any, error) {
	key, standardErr := x509.ParsePKCS8PrivateKey(der)
	if standardErr == nil {
		seedKey, ok := key.(*PrivateKey)
		if !ok {
			return key, nil
		}
		_, version, choice, suppliedPublic, recognized, err := parseExpandedPKCS8Envelope(der)
		if !recognized || err != nil || !validEnvelopeVersion(version, suppliedPublic) ||
			choice.Class != asn1.ClassContextSpecific || choice.Tag != 0 ||
			choice.IsCompound || len(choice.Bytes) != PrivateKeySize {
			return nil, errInvalidExpandedPKCS8
		}
		if suppliedPublic != nil && subtle.ConstantTimeCompare(suppliedPublic, seedKey.PublicKey().Bytes()) != 1 {
			return nil, errInvalidExpandedPKCS8
		}
		return key, nil
	}
	if len(der) > maxExpandedPKCS8DER {
		return key, standardErr
	}
	params, version, choice, suppliedPublic, recognized, err := parseExpandedPKCS8Envelope(der)
	if !recognized {
		return nil, standardErr
	}
	if err != nil {
		return nil, errInvalidExpandedPKCS8
	}
	if !validEnvelopeVersion(version, suppliedPublic) {
		return nil, errInvalidExpandedPKCS8
	}

	var private any
	switch {
	case choice.Class == asn1.ClassUniversal && choice.Tag == asn1.TagOctetString && !choice.IsCompound:
		private, err = NewExpandedPrivateKey(params, choice.Bytes)
	case choice.Class == asn1.ClassUniversal && choice.Tag == asn1.TagSequence && choice.IsCompound:
		private, err = parseBoth(params, choice.Bytes)
	default:
		return nil, errInvalidExpandedPKCS8
	}
	if err != nil {
		return nil, errInvalidExpandedPKCS8
	}
	if suppliedPublic != nil {
		var actual []byte
		switch value := private.(type) {
		case *PrivateKey:
			actual = value.PublicKey().Bytes()
		case *ExpandedPrivateKey:
			actual = value.public.Bytes()
		}
		if subtle.ConstantTimeCompare(suppliedPublic, actual) != 1 {
			return nil, errInvalidExpandedPKCS8
		}
	}
	return private, nil
}

func parseExpandedPKCS8Envelope(der []byte) (Parameters, int, asn1.RawValue, []byte, bool, error) {
	var outer asn1.RawValue
	rest, err := asn1.Unmarshal(der, &outer)
	if err != nil || len(rest) != 0 || outer.Class != asn1.ClassUniversal ||
		outer.Tag != asn1.TagSequence || !outer.IsCompound {
		return Parameters{}, 0, asn1.RawValue{}, nil, false, errInvalidExpandedPKCS8
	}
	fields := outer.Bytes
	var version int
	fields, err = asn1.Unmarshal(fields, &version)
	if err != nil {
		return Parameters{}, 0, asn1.RawValue{}, nil, false, err
	}
	var algorithm asn1.RawValue
	fields, err = asn1.Unmarshal(fields, &algorithm)
	if err != nil || algorithm.Class != asn1.ClassUniversal ||
		algorithm.Tag != asn1.TagSequence || !algorithm.IsCompound {
		return Parameters{}, 0, asn1.RawValue{}, nil, false, err
	}
	var oid asn1.ObjectIdentifier
	algorithmRest, err := asn1.Unmarshal(algorithm.Bytes, &oid)
	if err != nil {
		return Parameters{}, 0, asn1.RawValue{}, nil, false, err
	}
	params, recognized := parameterSetFromOID(oid)
	if !recognized {
		return Parameters{}, 0, asn1.RawValue{}, nil, false, nil
	}
	if len(algorithmRest) != 0 {
		return params, 0, asn1.RawValue{}, nil, true, errInvalidExpandedPKCS8
	}
	var privateKey []byte
	fields, err = asn1.Unmarshal(fields, &privateKey)
	if err != nil {
		return params, 0, asn1.RawValue{}, nil, true, err
	}
	var choice asn1.RawValue
	rest, err = asn1.Unmarshal(privateKey, &choice)
	if err != nil || len(rest) != 0 {
		return params, 0, asn1.RawValue{}, nil, true, errInvalidExpandedPKCS8
	}
	if len(fields) == 0 {
		return params, version, choice, nil, true, nil
	}
	var optional asn1.RawValue
	remaining, optionalErr := asn1.Unmarshal(fields, &optional)
	if optionalErr == nil && optional.Class == asn1.ClassContextSpecific &&
		optional.Tag == 0 && optional.IsCompound {
		if !validPKCS8Attributes(optional.Bytes) {
			return params, 0, asn1.RawValue{}, nil, true, errInvalidExpandedPKCS8
		}
		fields = remaining
		if len(fields) == 0 {
			return params, version, choice, nil, true, nil
		}
	}
	var publicField asn1.RawValue
	fields, err = asn1.Unmarshal(fields, &publicField)
	if err != nil || len(fields) != 0 || publicField.Class != asn1.ClassContextSpecific ||
		publicField.Tag != 1 || publicField.IsCompound || len(publicField.Bytes) < 2 || publicField.Bytes[0] != 0 {
		return params, 0, asn1.RawValue{}, nil, true, errInvalidExpandedPKCS8
	}
	return params, version, choice, publicField.Bytes[1:], true, nil
}

// The IMPLICIT [0] Attributes field contains DER-encoded Attribute sequences.
// Each Attribute has an OID and a nonempty SET OF values.
func validPKCS8Attributes(encoded []byte) bool {
	for len(encoded) != 0 {
		var attribute asn1.RawValue
		var err error
		encoded, err = asn1.Unmarshal(encoded, &attribute)
		if err != nil || attribute.Class != asn1.ClassUniversal ||
			attribute.Tag != asn1.TagSequence || !attribute.IsCompound {
			return false
		}
		var oid asn1.ObjectIdentifier
		rest, err := asn1.Unmarshal(attribute.Bytes, &oid)
		if err != nil {
			return false
		}
		var values asn1.RawValue
		rest, err = asn1.Unmarshal(rest, &values)
		if err != nil || len(rest) != 0 || values.Class != asn1.ClassUniversal ||
			values.Tag != asn1.TagSet || !values.IsCompound || len(values.Bytes) == 0 {
			return false
		}
		for len(values.Bytes) != 0 {
			var value asn1.RawValue
			values.Bytes, err = asn1.Unmarshal(values.Bytes, &value)
			if err != nil {
				return false
			}
		}
	}
	return true
}

func validEnvelopeVersion(version int, suppliedPublic []byte) bool {
	return version == 0 && suppliedPublic == nil || version == 1 && suppliedPublic != nil
}

func parameterSetFromOID(oid asn1.ObjectIdentifier) (Parameters, bool) {
	switch {
	case oid.Equal(asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}):
		return MLDSA44(), true
	case oid.Equal(asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}):
		return MLDSA65(), true
	case oid.Equal(asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}):
		return MLDSA87(), true
	default:
		return Parameters{}, false
	}
}

func parseBoth(params Parameters, encoded []byte) (*PrivateKey, error) {
	var seed []byte
	rest, err := asn1.Unmarshal(encoded, &seed)
	if err != nil || len(seed) != PrivateKeySize {
		return nil, errInvalidExpandedPKCS8
	}
	var expanded []byte
	rest, err = asn1.Unmarshal(rest, &expanded)
	if err != nil || len(rest) != 0 {
		return nil, errInvalidExpandedPKCS8
	}
	derived, err := expandedFromSeed(params, seed)
	if err != nil || subtle.ConstantTimeCompare(derived, expanded) != 1 {
		return nil, errInvalidExpandedPKCS8
	}
	return NewPrivateKey(params, seed)
}

func expandedFromSeed(params Parameters, seed []byte) ([]byte, error) {
	if len(seed) != PrivateKeySize {
		return nil, errInvalidExpandedPKCS8
	}
	var fixed [PrivateKeySize]byte
	copy(fixed[:], seed)
	switch params.String() {
	case "ML-DSA-44":
		_, key := mldsa44.NewKeyFromSeed(&fixed)
		return key.Bytes(), nil
	case "ML-DSA-65":
		_, key := mldsa65.NewKeyFromSeed(&fixed)
		return key.Bytes(), nil
	case "ML-DSA-87":
		_, key := mldsa87.NewKeyFromSeed(&fixed)
		return key.Bytes(), nil
	default:
		return nil, errInvalidExpandedPKCS8
	}
}
