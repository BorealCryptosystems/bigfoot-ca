package composite

import (
	"bytes"
	"encoding/asn1"
	"math/big"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

var (
	pathBasicConstraintsOID  = []byte{0x06, 0x03, 0x55, 0x1d, 0x13}
	pathKeyUsageOID          = []byte{0x06, 0x03, 0x55, 0x1d, 0x0f}
	pathExtendedUsageOID     = []byte{0x06, 0x03, 0x55, 0x1d, 0x25}
	pathSubjectKeyIDOID      = []byte{0x06, 0x03, 0x55, 0x1d, 0x0e}
	pathAuthorityKeyIDOID    = []byte{0x06, 0x03, 0x55, 0x1d, 0x23}
	pathSubjectAltNameOID    = []byte{0x06, 0x03, 0x55, 0x1d, 0x11}
	pathNameConstraintsOID   = []byte{0x06, 0x03, 0x55, 0x1d, 0x1e}
	pathCRLDistributionOID   = []byte{0x06, 0x03, 0x55, 0x1d, 0x1f}
	pathPoliciesOID          = []byte{0x06, 0x03, 0x55, 0x1d, 0x20}
	pathPolicyMappingsOID    = []byte{0x06, 0x03, 0x55, 0x1d, 0x21}
	pathPolicyConstraintsOID = []byte{0x06, 0x03, 0x55, 0x1d, 0x24}
	pathInhibitAnyPolicyOID  = []byte{0x06, 0x03, 0x55, 0x1d, 0x36}
)

type pathCertificate struct {
	profile               Profile
	pqcSubject            bool
	serial                []byte
	issuer                []byte
	subject               []byte
	notBefore             time.Time
	notAfter              time.Time
	isCA                  bool
	maxPathLen            int
	keyUsagePresent       bool
	canSignCert           bool
	canSignCRL            bool
	canSignData           bool
	extendedUsage         [][]byte
	subjectKeyID          []byte
	authorityKey          pathAuthorityKey
	names                 []pathName
	constraints           []pathNameConstraint
	crlDistributionPoints []string
	crlPoints             []pathCRLPoint
	directCRLCompatible   bool
	policies              []string
	policyMappings        []pathPolicyMapping
	requireExplicitPolicy int
	inhibitPolicyMapping  int
	inhibitAnyPolicy      int
}

func (view pathCertificate) validAt(now time.Time) bool {
	return !now.Before(view.notBefore) && !now.After(view.notAfter)
}

func (view pathCertificate) canAuthenticate() bool {
	return view.keyUsagePresent && view.canSignData
}

func (view pathCertificate) allowsPurpose(oid asn1.ObjectIdentifier) bool {
	if len(view.extendedUsage) == 0 {
		return true
	}
	wanted, err := asn1.Marshal(oid)
	if err != nil {
		return false
	}
	for _, item := range view.extendedUsage {
		if bytes.Equal(item, wanted) {
			return true
		}
	}
	return false
}

func (view pathCertificate) issuerKeyMatches(parent pathCertificate) bool {
	return view.authorityKey.matches(parent)
}

type pathCertificateSource interface {
	TBS() []byte
	Extensions() []DERExtension
	subjectProfile() Profile
}

// A CRL signer is identified by its own subject key, not by the algorithm
// used by its parent to certify it.
func (certificate *Certificate) subjectProfile() Profile {
	return certificate.SubjectPublicKey().Profile()
}

func readPathCertificate(certificate pathCertificateSource, limits DERLimits) (pathCertificate, error) {
	usageMode := pathUsageComposite
	if signed, ok := certificate.(pathSignedCertificate); ok && signed.composite == nil {
		usageMode = pathUsageClassic
		switch signed.subjectKey.(type) {
		case *slhdsa.PublicKey, *mldsa.PublicKey, *PublicKey:
			usageMode = pathUsagePQC
		}
	}
	parts, err := splitSequence(certificate.TBS())
	if err != nil || len(parts) < 7 {
		return pathCertificate{}, ErrChain
	}
	notBefore, notAfter, err := pathValidity(parts[4].full)
	if err != nil {
		return pathCertificate{}, err
	}
	subjectNames, subjectEmails, err := readPathSubjectNames(parts[5].full, limits)
	if err != nil {
		return pathCertificate{}, err
	}
	view := pathCertificate{
		profile:               certificate.subjectProfile(),
		pqcSubject:            usageMode == pathUsagePQC,
		serial:                bytes.Clone(parts[1].full),
		issuer:                bytes.Clone(parts[3].full),
		subject:               bytes.Clone(parts[5].full),
		notBefore:             notBefore,
		notAfter:              notAfter,
		maxPathLen:            -1,
		requireExplicitPolicy: -1,
		inhibitPolicyMapping:  -1,
		inhibitAnyPolicy:      -1,
		names:                 subjectNames,
		directCRLCompatible:   true,
	}
	hasSAN := false
	for _, extension := range certificate.Extensions() {
		switch {
		case bytes.Equal(extension.OID, pathBasicConstraintsOID):
			if err := view.readBasicConstraints(extension.Value); err != nil {
				return pathCertificate{}, err
			}
		case bytes.Equal(extension.OID, pathKeyUsageOID):
			if err := view.readKeyUsage(extension.Value, usageMode); err != nil {
				return pathCertificate{}, err
			}
		case bytes.Equal(extension.OID, pathExtendedUsageOID):
			if err := view.readExtendedUsage(extension.Value); err != nil {
				return pathCertificate{}, err
			}
		case bytes.Equal(extension.OID, pathSubjectKeyIDOID):
			if rest, err := asn1.Unmarshal(extension.Value, &view.subjectKeyID); err != nil || len(rest) != 0 || len(view.subjectKeyID) == 0 {
				return pathCertificate{}, ErrChain
			}
		case bytes.Equal(extension.OID, pathAuthorityKeyIDOID):
			view.authorityKey, err = readPathAuthorityKey(extension.Value, limits)
			if err != nil {
				return pathCertificate{}, err
			}
		case bytes.Equal(extension.OID, pathSubjectAltNameOID):
			names, err := readPathNames(extension.Value, limits)
			if err != nil {
				return pathCertificate{}, ErrChain
			}
			view.names = append(view.names, names...)
			hasSAN = true
		case bytes.Equal(extension.OID, pathNameConstraintsOID):
			constraints, err := readPathNameConstraints(extension.Value, limits)
			if err != nil {
				return pathCertificate{}, ErrChain
			}
			view.constraints = constraints
		case bytes.Equal(extension.OID, pathCRLDistributionOID):
			points, err := readExtendedCRLDistributionPoints(extension.Value, limits)
			if err != nil {
				return pathCertificate{}, err
			}
			view.crlPoints = points
			view.crlDistributionPoints, err = directCRLDistributionNames(points, limits)
			if err != nil {
				view.directCRLCompatible = false
			}
		case bytes.Equal(extension.OID, pathPoliciesOID):
			if err := view.readPolicies(extension.Value, extension.Critical, limits); err != nil {
				return pathCertificate{}, err
			}
		case bytes.Equal(extension.OID, pathPolicyMappingsOID):
			if err := view.readPolicyMappings(extension.Value, limits); err != nil {
				return pathCertificate{}, err
			}
		case bytes.Equal(extension.OID, pathPolicyConstraintsOID):
			if err := view.readPolicyConstraints(extension.Value, limits); err != nil {
				return pathCertificate{}, err
			}
		case bytes.Equal(extension.OID, pathInhibitAnyPolicyOID):
			value, err := pathNonnegativeInteger(extension.Value, limits)
			if err != nil {
				return pathCertificate{}, err
			}
			view.inhibitAnyPolicy = value
		default:
			if extension.Critical {
				return pathCertificate{}, ErrChain
			}
		}
	}
	if !hasSAN {
		view.names = append(view.names, subjectEmails...)
	}
	if usageMode == pathUsageComposite && !view.isCA && view.canSignCert {
		return pathCertificate{}, ErrChain
	}
	if view.pqcSubject && !view.isCA && view.canSignCert {
		return pathCertificate{}, ErrChain
	}
	return view, nil
}

func pathValidity(der []byte) (time.Time, time.Time, error) {
	fields, err := splitSequence(der)
	if err != nil || len(fields) != 2 {
		return time.Time{}, time.Time{}, ErrChain
	}
	start, err := parseRequiredTime(fields[0])
	if err != nil {
		return time.Time{}, time.Time{}, ErrChain
	}
	end, err := parseRequiredTime(fields[1])
	if err != nil || end.Before(start) {
		return time.Time{}, time.Time{}, ErrChain
	}
	return start, end, nil
}

func (view *pathCertificate) readBasicConstraints(der []byte) error {
	fields, err := splitSequence(der)
	if err != nil || len(fields) > 2 {
		return ErrChain
	}
	i := 0
	if i < len(fields) && fields[i].tag == 0x01 {
		if rest, err := asn1.Unmarshal(fields[i].full, &view.isCA); err != nil || len(rest) != 0 {
			return ErrChain
		}
		i++
	}
	if i < len(fields) {
		if fields[i].tag != 0x02 || !view.isCA {
			return ErrChain
		}
		var length *big.Int
		if rest, err := asn1.Unmarshal(fields[i].full, &length); err != nil || len(rest) != 0 || length.Sign() < 0 || !length.IsInt64() {
			return ErrChain
		}
		value := length.Int64()
		if int64(int(value)) != value {
			return ErrChain
		}
		view.maxPathLen = int(value)
		i++
	}
	if i != len(fields) {
		return ErrChain
	}
	return nil
}

type pathUsageMode uint8

const (
	pathUsageComposite pathUsageMode = iota
	pathUsageClassic
	pathUsagePQC
)

func (view *pathCertificate) readKeyUsage(der []byte, mode pathUsageMode) error {
	var bits asn1.BitString
	if rest, err := asn1.Unmarshal(der, &bits); err != nil || len(rest) != 0 || bits.BitLength > 9 {
		return ErrChain
	}
	allowed := false
	for bit := 0; bit < bits.BitLength; bit++ {
		if bits.At(bit) == 0 {
			continue
		}
		switch mode {
		case pathUsageComposite, pathUsagePQC:
			if bit != 0 && bit != 1 && bit != 5 && bit != 6 {
				return ErrChain
			}
			allowed = true
		case pathUsageClassic:
			// Go/Step-CA retain all nine RFC 5280 key-usage bits for
			// classical subjects; role checks below still enforce signing.
		default:
			return ErrChain
		}
	}
	if mode == pathUsagePQC && !allowed {
		return ErrChain
	}
	view.keyUsagePresent = true
	view.canSignData = bits.At(0) != 0
	view.canSignCert = bits.At(5) != 0
	view.canSignCRL = bits.At(6) != 0
	return nil
}

func (view *pathCertificate) readExtendedUsage(der []byte) error {
	fields, err := splitSequence(der)
	if err != nil || len(fields) == 0 {
		return ErrChain
	}
	for _, field := range fields {
		if field.tag != 0x06 {
			return ErrChain
		}
		view.extendedUsage = append(view.extendedUsage, bytes.Clone(field.full))
	}
	return nil
}
