package composite

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"net"
)

func buildCertificateExtensions(template *x509.Certificate, subjectEmpty bool, subjectKeyID, authorityKeyID []byte, limits DERLimits) ([]byte, error) {
	if len(template.ExtraExtensions)+len(template.OCSPServer)+len(template.IssuingCertificateURL)+
		len(template.DNSNames)+len(template.EmailAddresses)+len(template.IPAddresses)+len(template.URIs)+
		len(template.ExtKeyUsage)+len(template.UnknownExtKeyUsage)+
		len(template.Policies)+len(template.PolicyIdentifiers)+len(template.CRLDistributionPoints) > limits.MaxElements ||
		preflightTemplateValue(template.Policies, limits) != nil ||
		preflightTemplateValue(template.PolicyIdentifiers, limits) != nil ||
		preflightTemplateValue(template.UnknownExtKeyUsage, limits) != nil ||
		preflightTemplateValue(template.PolicyMappings, limits) != nil {
		return nil, ErrDER
	}
	if !consistentPolicyIdentifiers(template.Policies, template.PolicyIdentifiers) {
		return nil, ErrDER
	}
	var generated []pkix.Extension
	add := func(oid asn1.ObjectIdentifier, critical bool, value []byte) {
		if !hasExtension(template.ExtraExtensions, oid) {
			generated = append(generated, pkix.Extension{Id: oid, Critical: critical, Value: value})
		}
	}
	if template.KeyUsage != 0 {
		if template.KeyUsage < 0 || uint64(template.KeyUsage) > 0xffff {
			return nil, ErrDER
		}
		usage := uint16(template.KeyUsage)
		var bits [2]byte
		for bit := 0; bit < 16; bit++ {
			if usage&(1<<bit) != 0 {
				bits[bit/8] |= 1 << (7 - bit%8)
			}
		}
		length := 1
		if bits[1] != 0 {
			length = 2
		}
		last := bits[length-1]
		bitLength := length * 8
		for last&1 == 0 {
			bitLength--
			last >>= 1
		}
		value, err := asn1.Marshal(asn1.BitString{Bytes: bits[:length], BitLength: bitLength})
		if err != nil {
			return nil, ErrDER
		}
		add(asn1.ObjectIdentifier{2, 5, 29, 15}, true, value)
	}
	if len(template.ExtKeyUsage)+len(template.UnknownExtKeyUsage) != 0 {
		var oids []asn1.ObjectIdentifier
		for _, usage := range template.ExtKeyUsage {
			oid, ok := extendedUsageOID(usage)
			if !ok {
				return nil, ErrDER
			}
			oids = append(oids, oid)
		}
		oids = append(oids, template.UnknownExtKeyUsage...)
		encodedSize := 0
		for _, oid := range oids {
			contentSize, err := oidContentLength(oid, limits)
			if err != nil {
				return nil, err
			}
			itemSize := derTLVSize(contentSize)
			if itemSize > limits.MaxBytes-encodedSize {
				return nil, ErrDER
			}
			encodedSize += itemSize
		}
		if derTLVSize(encodedSize) > limits.MaxBytes {
			return nil, ErrDER
		}
		value, err := asn1.Marshal(oids)
		if err != nil || limits.check(len(value)) != nil {
			return nil, ErrDER
		}
		add(asn1.ObjectIdentifier{2, 5, 29, 37}, false, value)
	}
	if template.BasicConstraintsValid {
		if template.MaxPathLen < -1 || !template.IsCA &&
			(template.MaxPathLen > 0 || template.MaxPathLenZero) {
			return nil, ErrDER
		}
		maxPath := template.MaxPathLen
		if maxPath == 0 && !template.MaxPathLenZero {
			maxPath = -1
		}
		value, err := asn1.Marshal(struct {
			IsCA       bool `asn1:"optional"`
			MaxPathLen int  `asn1:"optional,default:-1"`
		}{template.IsCA, maxPath})
		if err != nil {
			return nil, ErrDER
		}
		add(asn1.ObjectIdentifier{2, 5, 29, 19}, true, value)
	}
	if len(subjectKeyID) != 0 {
		value, err := asn1.Marshal(subjectKeyID)
		if err != nil {
			return nil, ErrDER
		}
		add(asn1.ObjectIdentifier{2, 5, 29, 14}, false, value)
	}
	if len(authorityKeyID) != 0 {
		value, err := boundedSequence(limits, wrapDER(0x80, authorityKeyID))
		if err != nil {
			return nil, err
		}
		add(asn1.ObjectIdentifier{2, 5, 29, 35}, false, value)
	}
	if len(template.OCSPServer)+len(template.IssuingCertificateURL) != 0 {
		var methods [][]byte
		methodSize := 0
		for _, location := range template.OCSPServer {
			item, err := accessDescription(asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1}, location, limits)
			if err != nil {
				return nil, err
			}
			if err := appendBounded(&methods, &methodSize, item, limits); err != nil {
				return nil, err
			}
		}
		for _, location := range template.IssuingCertificateURL {
			item, err := accessDescription(asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 2}, location, limits)
			if err != nil {
				return nil, err
			}
			if err := appendBounded(&methods, &methodSize, item, limits); err != nil {
				return nil, err
			}
		}
		value, err := boundedSequence(limits, methods...)
		if err != nil {
			return nil, err
		}
		add(asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 1}, false, value)
	}
	if len(template.DNSNames)+len(template.EmailAddresses)+len(template.IPAddresses)+len(template.URIs) != 0 {
		value, err := marshalGeneralNames(template.DNSNames, template.EmailAddresses, template.IPAddresses, template.URIs, limits)
		if err != nil {
			return nil, err
		}
		add(asn1.ObjectIdentifier{2, 5, 29, 17}, subjectEmpty, value)
	}
	if len(template.Policies)+len(template.PolicyIdentifiers) != 0 {
		var policies [][]byte
		policySize := 0
		seenPolicies := make(map[string]bool)
		if len(template.Policies) != 0 {
			for _, oid := range template.Policies {
				content, err := oid.MarshalBinary()
				if err != nil || len(content) == 0 || !canonicalOID(content) || limits.check(len(content)) != nil {
					return nil, ErrDER
				}
				if seenPolicies[string(content)] {
					return nil, ErrDER
				}
				seenPolicies[string(content)] = true
				policy, err := boundedSequence(limits, wrapDER(0x06, content))
				if err != nil {
					return nil, err
				}
				if err := appendBounded(&policies, &policySize, policy, limits); err != nil {
					return nil, err
				}
			}
		} else {
			for _, oid := range template.PolicyIdentifiers {
				if _, err := oidContentLength(oid, limits); err != nil {
					return nil, err
				}
				identifier, err := asn1.Marshal(oid)
				if err != nil {
					return nil, ErrDER
				}
				if seenPolicies[string(identifier)] {
					return nil, ErrDER
				}
				seenPolicies[string(identifier)] = true
				policy, err := boundedSequence(limits, identifier)
				if err != nil {
					return nil, err
				}
				if err := appendBounded(&policies, &policySize, policy, limits); err != nil {
					return nil, err
				}
			}
		}
		value, err := boundedSequence(limits, policies...)
		if err != nil {
			return nil, err
		}
		add(asn1.ObjectIdentifier{2, 5, 29, 32}, false, value)
	}
	if err := addPolicyControlExtensions(template, limits, add); err != nil {
		return nil, err
	}
	if certificateHasNameConstraints(template) {
		value, err := marshalNameConstraints(template, limits)
		if err != nil {
			return nil, err
		}
		add(asn1.ObjectIdentifier{2, 5, 29, 30}, template.PermittedDNSDomainsCritical, value)
	}
	if len(template.CRLDistributionPoints) != 0 {
		var points [][]byte
		pointSize := 0
		for _, location := range template.CRLDistributionPoints {
			if !validIA5(location, limits) {
				return nil, ErrDER
			}
			fullName := wrapDER(0xa0, wrapDER(0x86, []byte(location)))
			pointName := wrapDER(0xa0, fullName)
			point, err := boundedSequence(limits, pointName)
			if err != nil {
				return nil, err
			}
			if err := appendBounded(&points, &pointSize, point, limits); err != nil {
				return nil, err
			}
		}
		value, err := boundedSequence(limits, points...)
		if err != nil {
			return nil, err
		}
		add(asn1.ObjectIdentifier{2, 5, 29, 31}, false, value)
	}
	all := append(generated, template.ExtraExtensions...)
	if len(all) == 0 {
		return nil, nil
	}
	return marshalExtensions(all, limits)
}

func accessDescription(method asn1.ObjectIdentifier, location string, limits DERLimits) ([]byte, error) {
	if !validIA5(location, limits) {
		return nil, ErrDER
	}
	oid, err := asn1.Marshal(method)
	if err != nil {
		return nil, ErrDER
	}
	return boundedSequence(limits, oid, wrapDER(0x86, []byte(location)))
}

func validIA5(value string, limits DERLimits) bool {
	if limits.check(len(value)) != nil {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] > 0x7f {
			return false
		}
	}
	return true
}

func certificateHasNameConstraints(template *x509.Certificate) bool {
	return len(template.PermittedDNSDomains)+len(template.ExcludedDNSDomains)+
		len(template.PermittedIPRanges)+len(template.ExcludedIPRanges)+
		len(template.PermittedEmailAddresses)+len(template.ExcludedEmailAddresses)+
		len(template.PermittedURIDomains)+len(template.ExcludedURIDomains) != 0
}

func marshalNameConstraints(template *x509.Certificate, limits DERLimits) ([]byte, error) {
	permitted, err := marshalGeneralSubtrees(
		template.PermittedDNSDomains, template.PermittedEmailAddresses,
		template.PermittedIPRanges, template.PermittedURIDomains, limits,
	)
	if err != nil {
		return nil, err
	}
	excluded, err := marshalGeneralSubtrees(
		template.ExcludedDNSDomains, template.ExcludedEmailAddresses,
		template.ExcludedIPRanges, template.ExcludedURIDomains, limits,
	)
	if err != nil {
		return nil, err
	}
	var parts [][]byte
	if len(permitted) != 0 {
		parts = append(parts, wrapDER(0xa0, permitted))
	}
	if len(excluded) != 0 {
		parts = append(parts, wrapDER(0xa1, excluded))
	}
	return boundedSequence(limits, parts...)
}

func marshalGeneralSubtrees(dns, emails []string, ips []*net.IPNet, uriDomains []string, limits DERLimits) ([]byte, error) {
	if len(dns)+len(emails)+len(ips)+len(uriDomains) > limits.MaxElements {
		return nil, ErrDER
	}
	if preflightTemplateValue(ips, limits) != nil {
		return nil, ErrDER
	}
	var subtrees [][]byte
	subtreeSize := 0
	add := func(tag byte, value []byte) error {
		item, err := boundedSequence(limits, wrapDER(tag, value))
		if err != nil {
			return err
		}
		return appendBounded(&subtrees, &subtreeSize, item, limits)
	}
	for _, value := range dns {
		if !validIA5(value, limits) || add(0x82, []byte(value)) != nil {
			return nil, ErrDER
		}
	}
	for _, value := range ips {
		if value == nil {
			return nil, ErrDER
		}
		masked := value.IP.Mask(value.Mask)
		if masked == nil || len(masked) != len(value.Mask) ||
			len(masked) == net.IPv6len && masked.To4() != nil {
			return nil, ErrDER
		}
		encoded := append(append([]byte(nil), masked...), value.Mask...)
		if add(0x87, encoded) != nil {
			return nil, ErrDER
		}
	}
	for _, value := range emails {
		if !validIA5(value, limits) || add(0x81, []byte(value)) != nil {
			return nil, ErrDER
		}
	}
	for _, value := range uriDomains {
		if !validIA5(value, limits) || add(0x86, []byte(value)) != nil {
			return nil, ErrDER
		}
	}
	var combined []byte
	for _, subtree := range subtrees {
		if len(subtree) > limits.MaxBytes-len(combined) {
			return nil, ErrDER
		}
		combined = append(combined, subtree...)
	}
	return combined, nil
}

func extendedUsageOID(usage x509.ExtKeyUsage) (asn1.ObjectIdentifier, bool) {
	if usage == x509.ExtKeyUsageAny {
		return asn1.ObjectIdentifier{2, 5, 29, 37, 0}, true
	}
	standard := map[x509.ExtKeyUsage]int{
		x509.ExtKeyUsageServerAuth:      1,
		x509.ExtKeyUsageClientAuth:      2,
		x509.ExtKeyUsageCodeSigning:     3,
		x509.ExtKeyUsageEmailProtection: 4,
		x509.ExtKeyUsageIPSECEndSystem:  5,
		x509.ExtKeyUsageIPSECTunnel:     6,
		x509.ExtKeyUsageIPSECUser:       7,
		x509.ExtKeyUsageTimeStamping:    8,
		x509.ExtKeyUsageOCSPSigning:     9,
	}
	if arc, ok := standard[usage]; ok {
		return asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, arc}, true
	}
	switch usage {
	case x509.ExtKeyUsageMicrosoftServerGatedCrypto:
		return asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 10, 3, 3}, true
	case x509.ExtKeyUsageNetscapeServerGatedCrypto:
		return asn1.ObjectIdentifier{2, 16, 840, 1, 113730, 4, 1}, true
	case x509.ExtKeyUsageMicrosoftCommercialCodeSigning:
		return asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 2, 1, 22}, true
	case x509.ExtKeyUsageMicrosoftKernelCodeSigning:
		return asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 61, 1, 1}, true
	default:
		return nil, false
	}
}
