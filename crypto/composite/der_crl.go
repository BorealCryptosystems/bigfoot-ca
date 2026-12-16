package composite

import (
	"crypto/x509"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

// RevocationList retains the exact signed TBSCertList. Chain validation performs CRL
// issuer, time, extension and revocation checks against a trusted chain.
type RevocationList struct {
	signedDER
	extensions []DERExtension
	entries    []DERRevokedEntry
}

// Extensions returns the complete CRL extension list.
func (list *RevocationList) Extensions() []DERExtension {
	if list == nil {
		return nil
	}
	return copyExtensions(list.extensions)
}

// RevokedEntries returns every signed revoked certificate entry.
func (list *RevocationList) RevokedEntries() []DERRevokedEntry {
	if list == nil {
		return nil
	}
	return copyRevokedEntries(list.entries)
}

func (list *RevocationList) Metadata() (*x509.RevocationList, error) {
	if list == nil {
		return nil, ErrDER
	}
	return x509.ParseRevocationList(list.rawDER)
}

func crlProfile(tbs []byte) (Profile, error) {
	parts, err := splitSequence(tbs)
	if err != nil {
		return 0, ErrDER
	}
	offset, err := crlVersionOffset(parts)
	if err != nil || len(parts) < offset+4 {
		return 0, ErrDER
	}
	if validateName(parts[offset+1].full) != nil {
		return 0, ErrDER
	}
	thisUpdate, err := parseRequiredTime(parts[offset+2])
	if err != nil {
		return 0, ErrDER
	}
	index := offset + 3
	if index >= len(parts) || !timeTag(parts[index].tag) {
		return 0, ErrDER
	}
	nextUpdate, err := parseRequiredTime(parts[index])
	if err != nil || nextUpdate.Before(thisUpdate) {
		return 0, ErrDER
	}
	index++
	if index < len(parts) && parts[index].tag == 0x30 {
		if validateRevokedEntries(parts[index].full) != nil {
			return 0, ErrDER
		}
		if offset == 0 {
			entries, _ := splitSequence(parts[index].full)
			for _, entry := range entries {
				fields, _ := splitSequence(entry.full)
				if len(fields) != 2 {
					return 0, ErrDER
				}
			}
		}
		index++
	}
	if index < len(parts) && parts[index].tag == 0xa0 {
		if offset == 0 {
			return 0, ErrDER
		}
		inner, rest, err := readElement(parts[index].value)
		if err != nil || len(rest) != 0 || inner.tag != 0x30 || validateExtensions(inner.full) != nil {
			return 0, ErrDER
		}
		index++
	}
	if index != len(parts) {
		return 0, ErrDER
	}
	return parseAlgorithm(parts[offset].full)
}

func crlVersionOffset(parts []derElement) (int, error) {
	if len(parts) == 0 {
		return 0, ErrDER
	}
	if parts[0].tag != 0x02 {
		return 0, nil
	}
	if _, err := parseVersion(parts[0], 1); err != nil {
		return 0, err
	}
	return 1, nil
}

func timeTag(tag byte) bool { return tag == 0x17 || tag == 0x18 }

// MarshalRevocationList signs a TBSCertList whose inner algorithm matches
// the issuer. The caller supplies serials and extensions in the TBS.
func MarshalRevocationList(tbs []byte, issuer *PrivateKey, limits DERLimits) ([]byte, error) {
	return marshalRevocationList(tbs, privateSigner(issuer), limits)
}

func marshalRevocationList(tbs []byte, issuer compositeSigner, limits DERLimits) ([]byte, error) {
	if !mldsa.Supported {
		return nil, capability.ToolchainUnavailable()
	}
	if issuer == nil || validateDER(tbs, limits) != nil {
		return nil, ErrDER
	}
	profile, err := crlProfile(tbs)
	if err != nil || profile != issuer.Profile() {
		return nil, ErrDER
	}
	der, err := signTBS(tbs, issuer, limits)
	if err != nil {
		return nil, err
	}
	if _, err := ParseRevocationList(der, limits); err != nil {
		return nil, err
	}
	return der, nil
}

func ParseRevocationList(der []byte, limits DERLimits) (*RevocationList, error) {
	if !mldsa.Supported {
		return nil, capability.ToolchainUnavailable()
	}
	signed, err := parseSignedDER(der, limits)
	if err != nil {
		return nil, err
	}
	profile, err := crlProfile(signed.tbs)
	if err != nil || profile != signed.profile {
		return nil, ErrDER
	}
	extensions, entries, err := parseCRLFields(signed.tbs)
	if err != nil {
		return nil, err
	}
	return &RevocationList{
		signedDER:  *signed,
		extensions: extensions,
		entries:    entries,
	}, nil
}
