package composite

import "bytes"

// DERAttribute is a signed CSR attribute. OID and each value are complete DER
// elements, including tags and lengths. The returned slices never alias the
// parsed request.
type DERAttribute struct {
	OID    []byte
	Values [][]byte
}

// DERExtension preserves the original identifier and extnValue octets. OID
// includes the DER tag and length; Value is the content of the OCTET STRING.
// This representation supports canonical OID arcs outside Go's int range.
type DERExtension struct {
	OID      []byte
	Critical bool
	Value    []byte
}

// DERRevokedEntry retains the serial number and revocation time as complete
// DER elements, together with all entry extensions.
type DERRevokedEntry struct {
	SerialNumber []byte
	Time         []byte
	Extensions   []DERExtension
}

func copyExtensions(input []DERExtension) []DERExtension {
	result := make([]DERExtension, len(input))
	for i, extension := range input {
		result[i] = DERExtension{
			OID:      bytes.Clone(extension.OID),
			Critical: extension.Critical,
			Value:    bytes.Clone(extension.Value),
		}
	}
	return result
}

func parseDERExtensions(der []byte) ([]DERExtension, error) {
	if err := validateExtensions(der); err != nil {
		return nil, err
	}
	elements, err := splitSequence(der)
	if err != nil {
		return nil, err
	}
	result := make([]DERExtension, 0, len(elements))
	for _, element := range elements {
		fields, err := splitSequence(element.full)
		if err != nil {
			return nil, ErrDER
		}
		result = append(result, DERExtension{
			OID:      bytes.Clone(fields[0].full),
			Critical: len(fields) == 3,
			Value:    bytes.Clone(fields[len(fields)-1].value),
		})
	}
	return result, nil
}

func parseCSRAttributes(der []byte) ([]DERAttribute, []DERExtension, error) {
	if err := validateCSRAttributes(der); err != nil {
		return nil, nil, err
	}
	var attributes []DERAttribute
	var extensions []DERExtension
	for len(der) != 0 {
		attribute, rest, err := readElement(der)
		if err != nil {
			return nil, nil, ErrDER
		}
		fields, err := splitSequence(attribute.full)
		if err != nil {
			return nil, nil, ErrDER
		}
		item := DERAttribute{OID: bytes.Clone(fields[0].full)}
		for values := fields[1].value; len(values) != 0; {
			value, next, err := readElement(values)
			if err != nil {
				return nil, nil, ErrDER
			}
			item.Values = append(item.Values, bytes.Clone(value.full))
			values = next
		}
		if bytes.Equal(item.OID, extensionRequestOID) {
			extensions, err = parseDERExtensions(item.Values[0])
			if err != nil {
				return nil, nil, err
			}
		}
		attributes = append(attributes, item)
		der = rest
	}
	return attributes, extensions, nil
}

var extensionRequestOID = []byte{
	0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x0e,
}

func copyAttributes(input []DERAttribute) []DERAttribute {
	result := make([]DERAttribute, len(input))
	for i, attribute := range input {
		result[i].OID = bytes.Clone(attribute.OID)
		result[i].Values = make([][]byte, len(attribute.Values))
		for j, value := range attribute.Values {
			result[i].Values[j] = bytes.Clone(value)
		}
	}
	return result
}

func parseCertificateExtensions(parts []derElement) ([]DERExtension, error) {
	for _, part := range parts {
		if part.tag != 0xa3 {
			continue
		}
		inner, rest, err := readElement(part.value)
		if err != nil || len(rest) != 0 {
			return nil, ErrDER
		}
		return parseDERExtensions(inner.full)
	}
	return nil, nil
}

func parseCRLFields(tbs []byte) ([]DERExtension, []DERRevokedEntry, error) {
	parts, err := splitSequence(tbs)
	if err != nil {
		return nil, nil, err
	}
	offset, err := crlVersionOffset(parts)
	if err != nil || len(parts) < offset+4 || !timeTag(parts[offset+3].tag) {
		return nil, nil, ErrDER
	}
	index := offset + 4
	var entries []DERRevokedEntry
	if index < len(parts) && parts[index].tag == 0x30 {
		items, err := splitSequence(parts[index].full)
		if err != nil {
			return nil, nil, err
		}
		for _, item := range items {
			fields, err := splitSequence(item.full)
			if err != nil || len(fields) < 2 || len(fields) > 3 {
				return nil, nil, ErrDER
			}
			entry := DERRevokedEntry{
				SerialNumber: bytes.Clone(fields[0].full),
				Time:         bytes.Clone(fields[1].full),
			}
			if len(fields) == 3 {
				entry.Extensions, err = parseDERExtensions(fields[2].full)
				if err != nil {
					return nil, nil, err
				}
			}
			entries = append(entries, entry)
		}
		index++
	}
	var extensions []DERExtension
	if index < len(parts) && parts[index].tag == 0xa0 {
		inner, rest, err := readElement(parts[index].value)
		if err != nil || len(rest) != 0 {
			return nil, nil, ErrDER
		}
		extensions, err = parseDERExtensions(inner.full)
		if err != nil {
			return nil, nil, err
		}
	}
	return extensions, entries, nil
}

func copyRevokedEntries(input []DERRevokedEntry) []DERRevokedEntry {
	result := make([]DERRevokedEntry, len(input))
	for i, entry := range input {
		result[i] = DERRevokedEntry{
			SerialNumber: bytes.Clone(entry.SerialNumber),
			Time:         bytes.Clone(entry.Time),
			Extensions:   copyExtensions(entry.Extensions),
		}
	}
	return result
}
