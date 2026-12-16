package composite

import (
	"bytes"
	"encoding/asn1"
	"math/big"
)

type pathPolicyMapping struct {
	issuer  string
	subject string
}

var pathAnyPolicy = string([]byte{0x06, 0x04, 0x55, 0x1d, 0x20, 0x00})
var pathCPSQualifierOID = []byte{0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x02, 0x01}

func (view *pathCertificate) readPolicies(der []byte, critical bool, limits DERLimits) error {
	if validateDER(der, limits) != nil {
		return ErrChain
	}
	policies, err := splitSequence(der)
	if err != nil || len(policies) == 0 {
		return ErrChain
	}
	seen := make(map[string]bool)
	for _, policy := range policies {
		fields, err := splitSequence(policy.full)
		if err != nil || len(fields) < 1 || len(fields) > 2 || fields[0].tag != 0x06 {
			return ErrChain
		}
		oid := string(fields[0].full)
		if seen[oid] {
			return ErrChain
		}
		seen[oid] = true
		if len(fields) == 2 {
			qualifiers, err := splitSequence(fields[1].full)
			if err != nil || len(qualifiers) == 0 {
				return ErrChain
			}
			for _, qualifier := range qualifiers {
				parts, err := splitSequence(qualifier.full)
				if err != nil || len(parts) != 2 || parts[0].tag != 0x06 {
					return ErrChain
				}
				switch {
				case bytes.Equal(parts[0].full, pathCPSQualifierOID):
					if parts[1].tag != 0x16 || len(parts[1].value) == 0 {
						return ErrChain
					}
				case bytes.Equal(parts[0].full, pathUserNoticeQualifierOID):
					if critical && !pathValidUserNotice(parts[1].full) {
						return ErrChain
					}
				case critical:
					return ErrChain
				}
			}
		}
		view.policies = append(view.policies, oid)
	}
	return nil
}

func (view *pathCertificate) readPolicyMappings(der []byte, limits DERLimits) error {
	if validateDER(der, limits) != nil {
		return ErrChain
	}
	mappings, err := splitSequence(der)
	if err != nil || len(mappings) == 0 {
		return ErrChain
	}
	for _, mapping := range mappings {
		fields, err := splitSequence(mapping.full)
		if err != nil || len(fields) != 2 || fields[0].tag != 0x06 || fields[1].tag != 0x06 {
			return ErrChain
		}
		issuer := string(fields[0].full)
		subject := string(fields[1].full)
		if issuer == pathAnyPolicy || subject == pathAnyPolicy {
			return ErrChain
		}
		view.policyMappings = append(view.policyMappings, pathPolicyMapping{issuer: issuer, subject: subject})
	}
	return nil
}

func (view *pathCertificate) readPolicyConstraints(der []byte, limits DERLimits) error {
	if validateDER(der, limits) != nil {
		return ErrChain
	}
	fields, err := splitSequence(der)
	if err != nil || len(fields) == 0 || len(fields) > 2 {
		return ErrChain
	}
	for index, field := range fields {
		if field.tag != 0x80 && field.tag != 0x81 ||
			index == 1 && fields[0].tag >= field.tag {
			return ErrChain
		}
		value, err := pathNonnegativeInteger(wrapDER(0x02, field.value), limits)
		if err != nil {
			return err
		}
		if field.tag == 0x80 {
			view.requireExplicitPolicy = value
		} else {
			view.inhibitPolicyMapping = value
		}
	}
	return nil
}

func pathNonnegativeInteger(der []byte, limits DERLimits) (int, error) {
	if validateDER(der, limits) != nil {
		return 0, ErrChain
	}
	var number *big.Int
	rest, err := asn1.Unmarshal(der, &number)
	if err != nil || len(rest) != 0 || number.Sign() < 0 || !number.IsInt64() {
		return 0, ErrChain
	}
	value := number.Int64()
	if int64(int(value)) != value {
		return 0, ErrChain
	}
	return int(value), nil
}
