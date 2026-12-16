package composite

import (
	"encoding/asn1"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

// SubjectPublicKeyInfo retains the exact DER and its validated composite key.
type SubjectPublicKeyInfo struct {
	rawDER  []byte
	profile Profile
	key     *PublicKey
}

func (info *SubjectPublicKeyInfo) RawDER() []byte {
	if info == nil {
		return nil
	}
	return append([]byte(nil), info.rawDER...)
}

func (info *SubjectPublicKeyInfo) Profile() Profile {
	if info == nil {
		return 0
	}
	return info.profile
}

func (info *SubjectPublicKeyInfo) Key() *PublicKey {
	if info == nil {
		return nil
	}
	return info.key
}

// MarshalSubjectPublicKeyInfo places raw RFC 10073 key bytes directly in the
// subjectPublicKey BIT STRING. Algorithm parameters are absent.
func MarshalSubjectPublicKeyInfo(key *PublicKey, limits DERLimits) ([]byte, error) {
	if !mldsa.Supported {
		return nil, capability.ToolchainUnavailable()
	}
	if key == nil {
		return nil, ErrKey
	}
	algorithm, err := algorithmDER(key.Profile())
	if err != nil {
		return nil, err
	}
	valid, err := ParsePublicKey(key.Profile(), key.Bytes())
	if err != nil || valid == nil {
		return nil, ErrKey
	}
	der, err := sequence(algorithm, bitString(key.Bytes()))
	if err != nil || validateDER(der, limits) != nil {
		return nil, ErrDER
	}
	return der, nil
}

func ParseSubjectPublicKeyInfo(der []byte, limits DERLimits) (*SubjectPublicKeyInfo, error) {
	if !mldsa.Supported {
		return nil, capability.ToolchainUnavailable()
	}
	if err := validateDER(der, limits); err != nil {
		return nil, err
	}
	parts, err := splitSequence(der)
	if err != nil || len(parts) != 2 {
		return nil, ErrDER
	}
	profile, err := parseAlgorithm(parts[0].full)
	if err != nil {
		return nil, err
	}
	raw, err := parseAlignedBits(parts[1])
	if err != nil {
		return nil, err
	}
	key, err := ParsePublicKey(profile, raw)
	if err != nil {
		return nil, err
	}
	return &SubjectPublicKeyInfo{rawDER: append([]byte(nil), der...), profile: profile, key: key}, nil
}

func parseVersion(el derElement, allowed ...int) (int, error) {
	if el.tag != 0x02 {
		return 0, ErrDER
	}
	var value int
	rest, err := asn1.Unmarshal(el.full, &value)
	if err != nil || len(rest) != 0 {
		return 0, ErrDER
	}
	for _, candidate := range allowed {
		if value == candidate {
			return value, nil
		}
	}
	return 0, ErrDER
}
