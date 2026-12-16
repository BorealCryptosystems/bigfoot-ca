package composite

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
)

// The deprecated PolicyIdentifiers view contains exactly the policies that
// encoding/asn1 can represent. Go's parser fills both views on read.
func consistentPolicyIdentifiers(policies []x509.OID, old []asn1.ObjectIdentifier) bool {
	if len(policies) == 0 || len(old) == 0 {
		return true
	}
	index := 0
	for _, policy := range policies {
		content, err := policy.MarshalBinary()
		if err != nil || len(content) == 0 || !canonicalOID(content) {
			return false
		}
		var representable asn1.ObjectIdentifier
		rest, err := asn1.Unmarshal(wrapDER(0x06, content), &representable)
		if err != nil {
			continue
		}
		if len(rest) != 0 || index >= len(old) || !representable.Equal(old[index]) {
			return false
		}
		index++
	}
	return index == len(old)
}

func policySkip(value int, zero bool) (bool, []byte, error) {
	if value < -1 || value == -1 && zero || value > 0 && zero {
		return false, nil, ErrDER
	}
	if value == -1 || value == 0 && !zero {
		return false, nil, nil
	}
	encoded, err := asn1.Marshal(value)
	if err != nil {
		return false, nil, ErrDER
	}
	return true, encoded, nil
}

func addPolicyControlExtensions(template *x509.Certificate, limits DERLimits, add func(asn1.ObjectIdentifier, bool, []byte)) error {
	if len(template.PolicyMappings) > 0 {
		if len(template.PolicyMappings) > limits.MaxElements {
			return ErrDER
		}
		var mappings [][]byte
		mappingSize := 0
		for _, mapping := range template.PolicyMappings {
			issuer, err := policyOID(mapping.IssuerDomainPolicy, limits)
			if err != nil {
				return err
			}
			subject, err := policyOID(mapping.SubjectDomainPolicy, limits)
			if err != nil {
				return err
			}
			// RFC 5280 forbids anyPolicy on either side of a mapping.
			anyPolicy := []byte{0x06, 0x04, 0x55, 0x1d, 0x20, 0x00}
			if bytes.Equal(issuer, anyPolicy) || bytes.Equal(subject, anyPolicy) {
				return ErrDER
			}
			pair, err := boundedSequence(limits, issuer, subject)
			if err != nil || appendBounded(&mappings, &mappingSize, pair, limits) != nil {
				return ErrDER
			}
		}
		value, err := boundedSequence(limits, mappings...)
		if err != nil {
			return err
		}
		add(asn1.ObjectIdentifier{2, 5, 29, 33}, true, value)
	}
	require, requireDER, err := policySkip(template.RequireExplicitPolicy, template.RequireExplicitPolicyZero)
	if err != nil {
		return err
	}
	inhibitMapping, mappingDER, err := policySkip(template.InhibitPolicyMapping, template.InhibitPolicyMappingZero)
	if err != nil {
		return err
	}
	if require || inhibitMapping {
		var parts [][]byte
		if require {
			integer, _, err := readElement(requireDER)
			if err != nil {
				return err
			}
			parts = append(parts, wrapDER(0x80, integer.value))
		}
		if inhibitMapping {
			integer, _, err := readElement(mappingDER)
			if err != nil {
				return err
			}
			parts = append(parts, wrapDER(0x81, integer.value))
		}
		value, err := boundedSequence(limits, parts...)
		if err != nil {
			return err
		}
		add(asn1.ObjectIdentifier{2, 5, 29, 36}, true, value)
	}
	inhibitAny, anyDER, err := policySkip(template.InhibitAnyPolicy, template.InhibitAnyPolicyZero)
	if err != nil {
		return err
	}
	if inhibitAny {
		add(asn1.ObjectIdentifier{2, 5, 29, 54}, true, anyDER)
	}
	return nil
}

func policyOID(oid x509.OID, limits DERLimits) ([]byte, error) {
	content, err := oid.MarshalBinary()
	if err != nil || len(content) == 0 || !canonicalOID(content) || limits.check(len(content)) != nil {
		return nil, ErrDER
	}
	return wrapDER(0x06, content), nil
}
