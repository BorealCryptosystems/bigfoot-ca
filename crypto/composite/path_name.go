package composite

import (
	"bytes"
	"encoding/asn1"
	"net"
	"net/url"
	"strings"
)

type pathName struct {
	tag   byte
	value []byte
}

type pathNameConstraint struct {
	pathName
	permitted bool
}

var pathEmailAddressOID = []byte{
	0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x01,
}

var pathDomainComponentOID = asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 25}

func readPathSubjectNames(der []byte, limits DERLimits) ([]pathName, []pathName, error) {
	if validateDER(der, limits) != nil || validateName(der) != nil {
		return nil, nil, ErrChain
	}
	rdns, err := splitSequence(der)
	if err != nil {
		return nil, nil, ErrChain
	}
	var subject []pathName
	if len(rdns) != 0 {
		subject = append(subject, pathName{tag: 0xa4, value: bytes.Clone(der)})
	}
	var emails []pathName
	for _, rdn := range rdns {
		for content := rdn.value; len(content) != 0; {
			attribute, rest, err := readElement(content)
			if err != nil {
				return nil, nil, ErrChain
			}
			fields, err := splitSequence(attribute.full)
			if err != nil || len(fields) != 2 {
				return nil, nil, ErrChain
			}
			if bytes.Equal(fields[0].full, pathEmailAddressOID) {
				if fields[1].tag != 0x16 || !validPathName(0x81, fields[1].value, false) {
					return nil, nil, ErrChain
				}
				emails = append(emails, pathName{tag: 0x81, value: bytes.Clone(fields[1].value)})
			}
			content = rest
		}
	}
	return subject, emails, nil
}

func readPathNames(der []byte, limits DERLimits) ([]pathName, error) {
	if validateDER(der, limits) != nil {
		return nil, ErrChain
	}
	fields, err := splitSequence(der)
	if err != nil || len(fields) == 0 {
		return nil, ErrChain
	}
	names := make([]pathName, 0, len(fields))
	for _, field := range fields {
		if field.tag == 0xa0 {
			mailbox, err := pathReadSmtpUTF8Mailbox(field.value)
			if err != nil {
				return nil, ErrChain
			}
			names = append(names, mailbox)
			continue
		}
		if !validPathName(field.tag, field.value, false) {
			return nil, ErrChain
		}
		names = append(names, pathName{tag: field.tag, value: bytes.Clone(field.value)})
	}
	return names, nil
}

func readPathNameConstraints(der []byte, limits DERLimits) ([]pathNameConstraint, error) {
	if validateDER(der, limits) != nil {
		return nil, ErrChain
	}
	fields, err := splitSequence(der)
	if err != nil || len(fields) == 0 || len(fields) > 2 {
		return nil, ErrChain
	}
	var constraints []pathNameConstraint
	seenPermitted := false
	seenExcluded := false
	for _, field := range fields {
		permitted := field.tag == 0xa0
		if field.tag != 0xa0 && field.tag != 0xa1 ||
			permitted && seenPermitted || !permitted && seenExcluded || len(field.value) == 0 {
			return nil, ErrChain
		}
		if permitted {
			seenPermitted = true
		} else {
			seenExcluded = true
		}
		for remaining := field.value; len(remaining) != 0; {
			subtree, rest, err := readElement(remaining)
			if err != nil || subtree.tag != 0x30 {
				return nil, ErrChain
			}
			parts, err := splitSequence(subtree.full)
			if err != nil || len(parts) != 1 || !validPathName(parts[0].tag, parts[0].value, true) {
				return nil, ErrChain
			}
			constraints = append(constraints, pathNameConstraint{
				pathName:  pathName{tag: parts[0].tag, value: bytes.Clone(parts[0].value)},
				permitted: permitted,
			})
			if len(constraints) > limits.MaxElements {
				return nil, ErrChain
			}
			remaining = rest
		}
	}
	return constraints, nil
}

func validPathName(tag byte, value []byte, constraint bool) bool {
	if len(value) == 0 {
		return false
	}
	switch tag {
	case 0x81, 0x82, 0x86:
		for _, b := range value {
			if b == 0 || b > 0x7f {
				return false
			}
		}
		if tag == 0x86 && !constraint {
			uri, err := url.Parse(string(value))
			if err != nil || uri.Scheme == "" {
				return false
			}
			if uri.Host == "" {
				return true
			}
			host := uri.Hostname()
			return host != "" && (net.ParseIP(host) != nil || pathValidASCIIDomain(host, false))
		}
		if tag == 0x86 {
			return pathValidASCIIDomain(string(value), true)
		}
		if tag == 0x82 {
			if !constraint && strings.HasPrefix(string(value), "*.") {
				return pathValidASCIIDomain(string(value[2:]), false) &&
					!bytes.ContainsRune(value[2:], '*')
			}
			return pathValidASCIIDomain(string(value), constraint)
		}
		if constraint {
			return pathValidASCIIDomain(string(value), true)
		}
		return pathValidMailbox(string(value), false)
	case 0x87:
		if constraint {
			return len(value) == 8 || len(value) == 32
		}
		return len(value) == 4 || len(value) == 16
	case 0xa4:
		return validateName(value) == nil
	default:
		return false
	}
}

func (issuer pathCertificate) permitsNames(child pathCertificate, work *int) bool {
	for _, name := range child.names {
		hasPermitted := false
		matchedPermitted := false
		for _, constraint := range issuer.constraints {
			if constraint.tag != name.tag {
				continue
			}
			if *work <= 0 {
				return false
			}
			*work = *work - 1
			if name.tag == 0xa4 && (!pathDirectoryNameComparable(name.value) ||
				!pathDirectoryNameComparable(constraint.value)) {
				return false
			}
			if name.tag == 0x86 {
				uri, err := url.Parse(string(name.value))
				if err != nil || uri.Hostname() == "" || net.ParseIP(uri.Hostname()) != nil {
					return false
				}
			}
			matched := pathNameMatches(name, constraint.pathName)
			if name.tag == 0x82 && bytes.HasPrefix(name.value, []byte("*.")) {
				all, overlap := pathDNSWildcardConstraint(string(name.value[2:]), string(constraint.value))
				if constraint.permitted {
					matched = all
				} else {
					matched = overlap
				}
			}
			if !constraint.permitted && matched {
				return false
			}
			if constraint.permitted {
				hasPermitted = true
				matchedPermitted = matchedPermitted || matched
			}
		}
		if hasPermitted && !matchedPermitted {
			return false
		}
	}
	return true
}

// A wildcard covers exactly one DNS label. A permitted subtree must contain
// every possible match; any overlap with an excluded subtree is rejected.
func pathDNSWildcardConstraint(suffix, constraint string) (all, overlap bool) {
	suffix = strings.ToLower(suffix)
	constraint = strings.ToLower(constraint)
	leadingDot := strings.HasPrefix(constraint, ".")
	base := strings.TrimPrefix(constraint, ".")
	all = suffix == base || strings.HasSuffix(suffix, "."+base)
	if all {
		return true, true
	}
	if !leadingDot && strings.HasSuffix(base, "."+suffix) {
		prefix := strings.TrimSuffix(base, "."+suffix)
		return false, prefix != "" && !strings.Contains(prefix, ".")
	}
	return false, false
}

func pathNameMatches(name, constraint pathName) bool {
	if name.tag != constraint.tag {
		return false
	}
	switch name.tag {
	case 0x82:
		return domainWithin(string(name.value), string(constraint.value), true)
	case 0x81:
		mailbox := string(name.value)
		index := strings.LastIndexByte(mailbox, '@')
		if index <= 0 || index == len(mailbox)-1 {
			return false
		}
		pattern := string(constraint.value)
		return domainWithin(mailbox[index+1:], pattern, false)
	case 0x86:
		uri, err := url.Parse(string(name.value))
		return err == nil && domainWithin(uri.Hostname(), string(constraint.value), false)
	case 0x87:
		length := len(name.value)
		if len(constraint.value) != length*2 {
			return false
		}
		for i := 0; i < length; i++ {
			if name.value[i]&constraint.value[length+i] != constraint.value[i]&constraint.value[length+i] {
				return false
			}
		}
		return true
	case 0xa4:
		return directoryWithin(name.value, constraint.value)
	default:
		return false
	}
}

func directoryWithin(subject, base []byte) bool {
	subjectRDNs, err := splitSequence(subject)
	if err != nil {
		return false
	}
	baseRDNs, err := splitSequence(base)
	if err != nil || len(baseRDNs) > len(subjectRDNs) {
		return false
	}
	for i, rdn := range baseRDNs {
		if !pathRDNMatches(subjectRDNs[i], rdn) {
			return false
		}
	}
	return true
}

func pathDNEqual(left, right []byte) bool {
	leftRDNs, err := splitSequence(left)
	if err != nil || len(leftRDNs) == 0 {
		return false
	}
	rightRDNs, err := splitSequence(right)
	return err == nil && len(rightRDNs) != 0 &&
		len(leftRDNs) == len(rightRDNs) && directoryWithin(left, right)
}

type pathAttribute struct {
	oid   []byte
	value derElement
}

func pathRDNAttributes(rdn derElement) ([]pathAttribute, bool) {
	if rdn.tag != 0x31 || len(rdn.value) == 0 {
		return nil, false
	}
	var attributes []pathAttribute
	for content := rdn.value; len(content) != 0; {
		attribute, rest, err := readElement(content)
		if err != nil || attribute.tag != 0x30 {
			return nil, false
		}
		fields, err := splitSequence(attribute.full)
		if err != nil || len(fields) != 2 || fields[0].tag != 0x06 {
			return nil, false
		}
		attributes = append(attributes, pathAttribute{oid: fields[0].full, value: fields[1]})
		content = rest
	}
	return attributes, true
}

func pathRDNMatches(subject, base derElement) bool {
	subjectAttributes, ok := pathRDNAttributes(subject)
	if !ok {
		return false
	}
	baseAttributes, ok := pathRDNAttributes(base)
	if !ok || len(subjectAttributes) != len(baseAttributes) {
		return false
	}
	used := make([]bool, len(subjectAttributes))
	for _, expected := range baseAttributes {
		found := false
		for i, actual := range subjectAttributes {
			if !used[i] && pathAttributeMatches(actual, expected) {
				used[i] = true
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func pathAttributeMatches(subject, base pathAttribute) bool {
	if !bytes.Equal(subject.oid, base.oid) {
		return false
	}
	var oid asn1.ObjectIdentifier
	if rest, err := asn1.Unmarshal(subject.oid, &oid); err != nil || len(rest) != 0 {
		return false
	}
	if oid.Equal(pathDomainComponentOID) {
		return subject.value.tag == 0x16 && base.value.tag == 0x16 &&
			strings.EqualFold(string(subject.value.value), string(base.value.value))
	}
	if bytes.Equal(subject.oid, pathEmailAddressOID) {
		return subject.value.tag == 0x16 && base.value.tag == 0x16 &&
			strings.EqualFold(string(subject.value.value), string(base.value.value))
	}
	if subject.value.tag == 0x0c || subject.value.tag == 0x13 {
		if base.value.tag != 0x0c && base.value.tag != 0x13 {
			return false
		}
		return pathDirectoryStringMatches(subject.value.value, base.value.value)
	}
	return bytes.Equal(subject.value.full, base.value.full)
}

// A directoryName subtree cannot be applied safely when a textual attribute
// uses an unsupported encoding or cannot be prepared under RFC 4518. This
// check is required for excluded as well as permitted subtrees.
func pathDirectoryNameComparable(name []byte) bool {
	rdns, err := splitSequence(name)
	if err != nil {
		return false
	}
	for _, rdn := range rdns {
		attributes, ok := pathRDNAttributes(rdn)
		if !ok {
			return false
		}
		for _, attribute := range attributes {
			var oid asn1.ObjectIdentifier
			if rest, err := asn1.Unmarshal(attribute.oid, &oid); err != nil || len(rest) != 0 {
				return false
			}
			isIA5Attribute := oid.Equal(pathDomainComponentOID) ||
				bytes.Equal(attribute.oid, pathEmailAddressOID)
			switch attribute.value.tag {
			case 0x0c, 0x13:
				if isIA5Attribute {
					return false
				}
				if _, ok := pathPrepareDirectoryString(attribute.value.value); !ok {
					return false
				}
			case 0x16:
				if !isIA5Attribute {
					return false
				}
				value := string(attribute.value.value)
				if oid.Equal(pathDomainComponentOID) {
					if strings.Contains(value, ".") || !pathValidASCIIDomain(value, false) {
						return false
					}
				} else if !pathValidMailbox(value, false) {
					return false
				}
			default:
				return false
			}
		}
	}
	return true
}

func domainWithin(domain, constraint string, includeSubdomains bool) bool {
	domain = strings.ToLower(strings.TrimSuffix(domain, "."))
	constraint = strings.ToLower(strings.TrimSuffix(constraint, "."))
	if domain == "" || constraint == "" {
		return false
	}
	if strings.HasPrefix(constraint, ".") {
		return strings.HasSuffix(domain, constraint) && len(domain) > len(constraint)
	}
	return domain == constraint || includeSubdomains && strings.HasSuffix(domain, "."+constraint)
}
