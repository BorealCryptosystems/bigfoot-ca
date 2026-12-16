package composite

import (
	"bytes"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/bits"
	"net"
	"net/url"
	"sort"
)

func marshalName(raw []byte, name pkix.Name, limits DERLimits) ([]byte, error) {
	if len(raw) != 0 {
		if limits.check(len(raw)) != nil || validateDER(raw, limits) != nil || validateName(raw) != nil {
			return nil, ErrDER
		}
		return bytes.Clone(raw), nil
	}
	if preflightName(name, limits) != nil {
		return nil, ErrDER
	}
	rdns := name.ToRDNSequence()
	for _, rdn := range rdns {
		for _, value := range rdn {
			if _, err := oidContentLength(value.Type, limits); err != nil {
				return nil, err
			}
			if text, ok := value.Value.(string); ok && limits.check(len(text)) != nil {
				return nil, ErrDER
			}
		}
	}
	der, err := asn1.Marshal(rdns)
	if err != nil || validateDER(der, limits) != nil || validateName(der) != nil {
		return nil, ErrDER
	}
	return der, nil
}

func boundedSequence(limits DERLimits, parts ...[]byte) ([]byte, error) {
	size := 0
	for _, part := range parts {
		if len(part) > limits.MaxBytes-size {
			return nil, ErrDER
		}
		size += len(part)
	}
	if derTLVSize(size) > limits.MaxBytes {
		return nil, ErrDER
	}
	result, err := sequence(parts...)
	if err != nil || limits.check(len(result)) != nil {
		return nil, ErrDER
	}
	return result, nil
}

func derTLVSize(content int) int {
	if content < 0 || content > int(^uint(0)>>1)-6 {
		return int(^uint(0) >> 1)
	}
	if content < 128 {
		return content + 2
	}
	lengthBytes := 0
	for n := content; n != 0; n >>= 8 {
		lengthBytes++
	}
	return content + 2 + lengthBytes
}

func appendBounded(parts *[][]byte, size *int, value []byte, limits DERLimits) error {
	if len(value) > limits.MaxBytes-*size || len(*parts) >= limits.MaxElements {
		return ErrDER
	}
	*size += len(value)
	*parts = append(*parts, value)
	return nil
}

func marshalExtensions(extensions []pkix.Extension, limits DERLimits) ([]byte, error) {
	if len(extensions) > limits.MaxElements {
		return nil, ErrDER
	}
	var parts [][]byte
	size := 0
	for _, extension := range extensions {
		oidLength, err := oidContentLength(extension.Id, limits)
		if err != nil || limits.check(len(extension.Value)) != nil {
			return nil, ErrDER
		}
		remaining := limits.MaxBytes - size
		oidSize := derTLVSize(oidLength)
		valueSize := derTLVSize(len(extension.Value))
		if oidSize > remaining || valueSize > remaining-oidSize {
			return nil, ErrDER
		}
		contentLength := oidSize + valueSize
		if extension.Critical {
			if 3 > remaining-contentLength {
				return nil, ErrDER
			}
			contentLength += 3
		}
		if derTLVSize(contentLength) > remaining {
			return nil, ErrDER
		}
		der, err := asn1.Marshal(extension)
		if err != nil || limits.check(len(der)) != nil {
			return nil, ErrDER
		}
		if err := appendBounded(&parts, &size, der, limits); err != nil {
			return nil, err
		}
	}
	return boundedSequence(limits, parts...)
}

func oidContentLength(oid asn1.ObjectIdentifier, limits DERLimits) (int, error) {
	if len(oid) < 2 || len(oid)-1 > limits.MaxBytes || oid[0] < 0 || oid[0] > 2 ||
		oid[1] < 0 || oid[0] < 2 && oid[1] >= 40 {
		return 0, ErrDER
	}
	length := 0
	for i := 1; i < len(oid); i++ {
		arc := uint64(oid[i])
		if oid[i] < 0 {
			return 0, ErrDER
		}
		if i == 1 {
			// encoding/asn1 combines the first two arcs in an int. Reject
			// values it would overflow before the template is signed.
			if oid[1] > int(^uint(0)>>1)-oid[0]*40 {
				return 0, ErrDER
			}
			arc += uint64(oid[0] * 40)
		}
		encoded := 1
		if arc != 0 {
			encoded = (bits.Len64(arc) + 6) / 7
		}
		if encoded > limits.MaxBytes-length {
			return 0, ErrDER
		}
		length += encoded
	}
	return length, nil
}

func marshalGeneralNames(dns, email []string, ips []net.IP, uris []*url.URL, limits DERLimits) ([]byte, error) {
	if len(dns)+len(email)+len(ips)+len(uris) > limits.MaxElements {
		return nil, ErrDER
	}
	var names [][]byte
	size := 0
	addText := func(tag byte, text string) error {
		if limits.check(len(text)) != nil {
			return ErrDER
		}
		for _, b := range []byte(text) {
			if b > 0x7f {
				return ErrDER
			}
		}
		return appendBounded(&names, &size, wrapDER(tag, []byte(text)), limits)
	}
	for _, name := range dns {
		if err := addText(0x82, name); err != nil {
			return nil, err
		}
	}
	for _, address := range email {
		if err := addText(0x81, address); err != nil {
			return nil, err
		}
	}
	for _, ip := range ips {
		value := ip.To4()
		if value == nil {
			value = ip.To16()
		}
		if value == nil {
			return nil, ErrDER
		}
		if err := appendBounded(&names, &size, wrapDER(0x87, value), limits); err != nil {
			return nil, err
		}
	}
	for _, uri := range uris {
		if uri == nil {
			return nil, ErrDER
		}
		if preflightTemplateValue(uri, limits) != nil {
			return nil, ErrDER
		}
		if err := addText(0x86, uri.String()); err != nil {
			return nil, err
		}
	}
	return boundedSequence(limits, names...)
}

func sortedSet(parts [][]byte, limits DERLimits) ([]byte, error) {
	if len(parts) > limits.MaxElements {
		return nil, ErrDER
	}
	sort.Slice(parts, func(i, j int) bool { return bytes.Compare(parts[i], parts[j]) < 0 })
	content := 0
	for _, part := range parts {
		if len(part) > limits.MaxBytes-content {
			return nil, ErrDER
		}
		content += len(part)
	}
	if derTLVSize(content) > limits.MaxBytes {
		return nil, ErrDER
	}
	joined := make([]byte, 0, content)
	for _, part := range parts {
		joined = append(joined, part...)
	}
	return wrapDER(0x31, joined), nil
}
