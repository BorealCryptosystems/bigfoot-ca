package composite

import (
	"bytes"
	"encoding/asn1"
	"time"
)

// The CSR attributes field is an IMPLICIT SET OF Attribute. Its members
// retain their original DER, but the Attribute envelope must be unambiguous.
func validateCSRAttributes(value []byte) error {
	if !orderedSet(value) {
		return ErrDER
	}
	seenExtensionRequest := false
	for len(value) != 0 {
		attribute, rest, err := readElement(value)
		if err != nil || attribute.tag != 0x30 {
			return ErrDER
		}
		fields, err := splitSequence(attribute.full)
		if err != nil || len(fields) != 2 || fields[0].tag != 0x06 ||
			fields[1].tag != 0x31 || len(fields[1].value) == 0 ||
			!orderedSet(fields[1].value) {
			return ErrDER
		}
		// 1.2.840.113549.1.9.14; canonical DER was checked by validateDER.
		// Compare only this OID so other valid attributes can use large arcs.
		if bytes.Equal(fields[0].full, []byte{
			0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x0e,
		}) {
			if seenExtensionRequest {
				return ErrDER
			}
			seenExtensionRequest = true
			extensions, remaining, err := readElement(fields[1].value)
			if err != nil || len(remaining) != 0 || extensions.tag != 0x30 ||
				validateExtensions(extensions.full) != nil {
				return ErrDER
			}
		}
		value = rest
	}
	return nil
}

func validateName(der []byte) error {
	rdns, err := splitSequence(der)
	if err != nil {
		return ErrDER
	}
	for _, rdn := range rdns {
		if rdn.tag != 0x31 || len(rdn.value) == 0 {
			return ErrDER
		}
		for content := rdn.value; len(content) != 0; {
			attribute, rest, err := readElement(content)
			if err != nil || attribute.tag != 0x30 {
				return ErrDER
			}
			fields, err := splitSequence(attribute.full)
			if err != nil || len(fields) != 2 || fields[0].tag != 0x06 {
				return ErrDER
			}
			content = rest
		}
	}
	return nil
}

func validateValidity(der []byte) error {
	fields, err := splitSequence(der)
	if err != nil || len(fields) != 2 || !timeTag(fields[0].tag) || !timeTag(fields[1].tag) {
		return ErrDER
	}
	begin, err := parseRequiredTime(fields[0])
	if err != nil {
		return err
	}
	end, err := parseRequiredTime(fields[1])
	if err != nil || end.Before(begin) {
		return ErrDER
	}
	return nil
}

func parseRequiredTime(element derElement) (time.Time, error) {
	if !timeTag(element.tag) {
		return time.Time{}, ErrDER
	}
	var value time.Time
	rest, err := asn1.Unmarshal(element.full, &value)
	if err != nil || len(rest) != 0 || value.IsZero() {
		return time.Time{}, ErrDER
	}
	return value, nil
}

func validateRevokedEntries(der []byte) error {
	entries, err := splitSequence(der)
	if err != nil || len(entries) == 0 {
		return ErrDER
	}
	for _, entry := range entries {
		fields, err := splitSequence(entry.full)
		if err != nil || len(fields) < 2 || len(fields) > 3 ||
			!validCertificateSerial(fields[0]) || !timeTag(fields[1].tag) {
			return ErrDER
		}
		if _, err := parseRequiredTime(fields[1]); err != nil {
			return ErrDER
		}
		if len(fields) == 3 && validateExtensions(fields[2].full) != nil {
			return ErrDER
		}
	}
	return nil
}

func validCertificateSerial(element derElement) bool {
	return element.tag == 0x02 && len(element.value) > 0 && len(element.value) <= 20 &&
		element.value[0]&0x80 == 0 &&
		!(len(element.value) == 1 && element.value[0] == 0)
}
