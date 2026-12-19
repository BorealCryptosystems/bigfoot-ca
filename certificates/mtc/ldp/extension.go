// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ldp

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"net"
	"net/url"
	"path"
	"strconv"
	"strings"
)

// ExperimentalOID accepts only an explicitly configured private-enterprise
// identifier. The LDP draft has not yet received its id-pe assignment.
func ExperimentalOID(value string) (asn1.ObjectIdentifier, error) {
	const prefix = "1.3.6.1.4.1."
	if !strings.HasPrefix(value, prefix) || len(value) > 96 {
		return nil, ErrEncoding
	}
	parts := strings.Split(value, ".")
	if len(parts) < 8 || len(parts) > 20 {
		return nil, ErrEncoding
	}
	oid := make(asn1.ObjectIdentifier, 0, len(parts))
	for _, part := range parts {
		if part == "" || len(part) > 1 && part[0] == '0' {
			return nil, ErrEncoding
		}
		for _, digit := range part {
			if digit < '0' || digit > '9' {
				return nil, ErrEncoding
			}
		}
		arc, err := strconv.ParseUint(part, 10, 31)
		if err != nil {
			return nil, ErrEncoding
		}
		oid = append(oid, int(arc))
	}
	if oid[7] == 0 {
		return nil, ErrEncoding
	}
	encoded, err := asn1.Marshal(oid)
	if err != nil || len(encoded) > 64 {
		return nil, ErrEncoding
	}
	return oid, nil
}

// ParseBaseURI checks the URI syntax before any network request. The caller
// must additionally apply an authority-specific origin and address policy to
// prevent certificate-supplied endpoints from reaching unapproved services.
func ParseBaseURI(value string, maxBytes int) (*url.URL, error) {
	if maxBytes <= 0 || len(value) == 0 || len(value) > maxBytes {
		return nil, ErrLimit
	}
	for _, octet := range []byte(value) {
		if octet < 0x21 || octet > 0x7e {
			return nil, ErrEncoding
		}
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed == nil {
		return nil, ErrEncoding
	}
	cleanPath := path.Clean(parsed.Path)
	canonicalPath := parsed.Path == "" || cleanPath == parsed.Path ||
		strings.HasSuffix(parsed.EscapedPath(), "/") &&
			cleanPath+"/" == parsed.Path
	if parsed.Scheme != "https" ||
		parsed.Opaque != "" || parsed.User != nil ||
		parsed.RawQuery != "" || parsed.ForceQuery ||
		parsed.Fragment != "" || parsed.RawFragment != "" ||
		parsed.Host == "" || parsed.Hostname() == "" ||
		strings.Contains(parsed.Path, "\\") ||
		strings.Contains(parsed.Path, "//") ||
		!canonicalPath {
		return nil, ErrEncoding
	}
	if parsed.String() != value || strings.HasSuffix(parsed.Hostname(), ".") {
		return nil, ErrEncoding
	}
	port := parsed.Port()
	if port != "" {
		parsedPort, err := strconv.ParseUint(port, 10, 16)
		if err != nil || parsedPort == 0 ||
			strconv.FormatUint(parsedPort, 10) != port {
			return nil, ErrEncoding
		}
	}
	if ip := net.ParseIP(parsed.Hostname()); ip == nil {
		if !validDNSHost(parsed.Hostname()) {
			return nil, ErrEncoding
		}
	}
	return parsed, nil
}

func validDNSHost(host string) bool {
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 ||
			label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, character := range []byte(label) {
			if character >= 'a' && character <= 'z' ||
				character >= 'A' && character <= 'Z' ||
				character >= '0' && character <= '9' ||
				character == '-' {
				continue
			}
			return false
		}
	}
	return true
}

func marshalURIs(values []string, maxURIs, maxBytes int) ([]byte, error) {
	if maxURIs <= 0 || len(values) == 0 || len(values) > maxURIs ||
		maxBytes <= 0 {
		return nil, ErrLimit
	}
	items := make([]asn1.RawValue, 0, len(values))
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		if _, exists := seen[value]; exists {
			return nil, ErrEncoding
		}
		if _, err := ParseBaseURI(value, maxBytes); err != nil {
			return nil, err
		}
		seen[value] = struct{}{}
		items = append(items, asn1.RawValue{
			Class: asn1.ClassUniversal,
			Tag:   asn1.TagIA5String,
			Bytes: []byte(value),
		})
	}
	encoded, err := asn1.Marshal(items)
	if err != nil || len(encoded) > maxBytes {
		return nil, ErrLimit
	}
	return encoded, nil
}

func parseURIs(data []byte, maxURIs, maxBytes int) ([]string, error) {
	if maxURIs <= 0 || maxBytes <= 0 || len(data) == 0 ||
		len(data) > maxBytes {
		return nil, ErrLimit
	}
	var outer asn1.RawValue
	rest, err := asn1.Unmarshal(data, &outer)
	if err != nil || len(rest) != 0 || outer.Class != asn1.ClassUniversal ||
		outer.Tag != asn1.TagSequence || !outer.IsCompound {
		return nil, ErrEncoding
	}
	var values []string
	seen := make(map[string]struct{})
	for remaining := outer.Bytes; len(remaining) != 0; {
		if len(values) >= maxURIs {
			return nil, ErrLimit
		}
		var item asn1.RawValue
		remaining, err = asn1.Unmarshal(remaining, &item)
		if err != nil || item.Class != asn1.ClassUniversal ||
			item.Tag != asn1.TagIA5String || item.IsCompound {
			return nil, ErrEncoding
		}
		value := string(item.Bytes)
		if _, exists := seen[value]; exists {
			return nil, ErrEncoding
		}
		if _, err := ParseBaseURI(value, maxBytes); err != nil {
			return nil, err
		}
		seen[value] = struct{}{}
		values = append(values, value)
	}
	if len(values) == 0 {
		return nil, ErrEncoding
	}
	canonical, err := marshalURIs(values, maxURIs, maxBytes)
	if err != nil || !bytes.Equal(canonical, data) {
		return nil, ErrEncoding
	}
	return values, nil
}

// BuildExtension creates the noncritical experimental LDP extension. The OID,
// URI count and byte budget must be supplied by configuration.
func BuildExtension(oidText string, uris []string, maxURIs,
	maxBytes int,
) (pkix.Extension, error) {
	oid, err := ExperimentalOID(oidText)
	if err != nil {
		return pkix.Extension{}, err
	}
	value, err := marshalURIs(uris, maxURIs, maxBytes)
	if err != nil {
		return pkix.Extension{}, err
	}
	return pkix.Extension{Id: oid, Critical: false, Value: value}, nil
}

// ParseExtension accepts only one matching noncritical extension. A missing
// extension fails; the caller may decide whether LDP is needed at all.
func ParseExtension(cert *x509.Certificate, oidText string,
	maxURIs, maxBytes int,
) ([]string, error) {
	if cert == nil {
		return nil, ErrEncoding
	}
	oid, err := ExperimentalOID(oidText)
	if err != nil {
		return nil, err
	}
	var matching *pkix.Extension
	for index := range cert.Extensions {
		extension := &cert.Extensions[index]
		if !extension.Id.Equal(oid) {
			continue
		}
		if matching != nil || extension.Critical {
			return nil, ErrEncoding
		}
		matching = extension
	}
	if matching == nil {
		return nil, ErrEncoding
	}
	return parseURIs(matching.Value, maxURIs, maxBytes)
}
