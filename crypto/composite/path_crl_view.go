package composite

import (
	"bytes"
	"encoding/asn1"
	"math/big"
	"time"
)

type pathCRLEntryKey struct {
	issuer string
	serial string
}

type pathCRLEntry struct {
	reason int
}

// pathCRLView contains interpreted fields of a signed CRL. Signature and
// certification-path checks are performed separately with the selected key.
type pathCRLView struct {
	list            pathSignedCRL
	issuer          []byte
	number          *big.Int
	nextUpdate      time.Time
	deltaBase       *big.Int
	authorityKey    pathAuthorityKey
	authorityKeyDER []byte
	idp             *pathCRLIssuingPoint
	idpDER          []byte
	entries         map[pathCRLEntryKey]pathCRLEntry
	versionTwo      bool
}

func readPathCRL(encoded []byte, options ChainOptions) (pathCRLView, error) {
	return readPathCRLForMode(encoded, options, false)
}

func readPathCRLForMode(encoded []byte, options ChainOptions, allowSLH bool) (pathCRLView, error) {
	if len(encoded) > options.DERLimits.MaxBytes {
		return pathCRLView{}, ErrChain
	}
	list, err := parsePathSignedCRL(encoded, options.DERLimits, allowSLH)
	if err != nil {
		return pathCRLView{}, ErrChain
	}
	parts, err := splitSequence(list.TBS())
	if err != nil {
		return pathCRLView{}, ErrChain
	}
	offset, err := crlVersionOffset(parts)
	if err != nil || len(parts) < offset+4 {
		return pathCRLView{}, ErrChain
	}
	thisUpdate, err := parseRequiredTime(parts[offset+2])
	if err != nil || options.Time.Before(thisUpdate) {
		return pathCRLView{}, ErrChain
	}
	nextUpdate, err := parseRequiredTime(parts[offset+3])
	if err != nil || options.Time.After(nextUpdate) {
		return pathCRLView{}, ErrChain
	}
	view := pathCRLView{
		list:       list,
		nextUpdate: nextUpdate,
		issuer:     bytes.Clone(parts[offset+1].full),
		versionTwo: offset == 1,
		entries:    make(map[pathCRLEntryKey]pathCRLEntry),
	}
	for _, extension := range list.Extensions() {
		switch {
		case bytes.Equal(extension.OID, pathAuthorityKeyIDOID):
			view.authorityKey, err = readPathAuthorityKey(extension.Value, options.DERLimits)
			if err != nil {
				return pathCRLView{}, err
			}
			view.authorityKeyDER = bytes.Clone(extension.Value)
		case bytes.Equal(extension.OID, pathCRLNumberOID):
			view.number, err = readPathCRLNumber(extension.Value)
			if err != nil {
				return pathCRLView{}, err
			}
		case bytes.Equal(extension.OID, pathCRLDeltaOID):
			if !extension.Critical {
				return pathCRLView{}, ErrChain
			}
			view.deltaBase, err = readPathCRLNumber(extension.Value)
			if err != nil {
				return pathCRLView{}, err
			}
		case bytes.Equal(extension.OID, pathCRLIssuingPointOID):
			if !extension.Critical {
				return pathCRLView{}, ErrChain
			}
			idp, err := readExtendedCRLIssuingPoint(extension.Value, options.DERLimits)
			if err != nil {
				return pathCRLView{}, err
			}
			view.idp = &idp
			view.idpDER = bytes.Clone(extension.Value)
		default:
			if extension.Critical {
				return pathCRLView{}, ErrChain
			}
		}
	}
	if view.versionTwo && (view.number == nil || len(view.authorityKeyDER) == 0) ||
		view.deltaBase != nil && (view.number == nil || view.deltaBase.Cmp(view.number) >= 0) {
		return pathCRLView{}, ErrChain
	}
	currentIssuer := view.issuer
	for _, entry := range list.RevokedEntries() {
		reason := -1
		for _, extension := range entry.Extensions {
			switch {
			case bytes.Equal(extension.OID, pathCRLReasonOID):
				var code asn1.Enumerated
				if rest, err := asn1.Unmarshal(extension.Value, &code); err != nil ||
					len(rest) != 0 || code < 0 || code == 7 || code > 10 ||
					code == 8 && view.deltaBase == nil {
					return pathCRLView{}, ErrChain
				}
				reason = int(code)
			case bytes.Equal(extension.OID, pathCRLInvalidityOID):
				invalidity, rest, err := readElement(extension.Value)
				if err != nil || len(rest) != 0 || invalidity.tag != 0x18 {
					return pathCRLView{}, ErrChain
				}
				if _, err := parseRequiredTime(invalidity); err != nil {
					return pathCRLView{}, ErrChain
				}
			case bytes.Equal(extension.OID, pathCRLCertificateIssuerOID):
				if !extension.Critical || view.idp == nil || !view.idp.indirect {
					return pathCRLView{}, ErrChain
				}
				currentIssuer, err = readCRLEntryIssuer(extension.Value, options.DERLimits)
				if err != nil {
					return pathCRLView{}, err
				}
			default:
				if extension.Critical {
					return pathCRLView{}, ErrChain
				}
			}
		}
		key := pathCRLEntryKey{issuer: string(currentIssuer), serial: string(entry.SerialNumber)}
		if _, duplicate := view.entries[key]; duplicate {
			return pathCRLView{}, ErrChain
		}
		view.entries[key] = pathCRLEntry{reason: reason}
	}
	return view, nil
}

func readPathCRLNumber(der []byte) (*big.Int, error) {
	var number *big.Int
	rest, err := asn1.Unmarshal(der, &number)
	if err != nil || len(rest) != 0 || number == nil || number.Sign() < 0 {
		return nil, ErrChain
	}
	return number, nil
}

func readCRLEntryIssuer(der []byte, limits DERLimits) ([]byte, error) {
	names, err := readPathNames(der, limits)
	if err != nil {
		return nil, ErrChain
	}
	var issuer []byte
	for _, name := range names {
		if name.tag != 0xa4 {
			continue
		}
		if issuer != nil {
			return nil, ErrChain
		}
		issuer = bytes.Clone(name.value)
	}
	if issuer == nil {
		return nil, ErrChain
	}
	return issuer, nil
}

func (view pathCRLView) hasEntry(issuer, serial []byte) (pathCRLEntry, bool) {
	entry, found := view.entries[pathCRLEntryKey{issuer: string(issuer), serial: string(serial)}]
	return entry, found
}

// A certificateIssuer must retain the certificate issuer's exact DN encoding.
// Reject a second encoding of the same DN and serial rather than treating it
// as an unrelated issuer or allowing conflicting status for the same target.
func (view pathCRLView) ambiguousEntryIssuer(issuer, serial []byte) bool {
	issuerComparable := false
	issuerChecked := false
	for key := range view.entries {
		if key.serial != string(serial) || key.issuer == string(issuer) {
			continue
		}
		if !issuerChecked {
			issuerComparable = pathDirectoryNameComparable(issuer)
			issuerChecked = true
		}
		entryIssuer := []byte(key.issuer)
		if !issuerComparable || !pathDirectoryNameComparable(entryIssuer) ||
			pathDNEqual(entryIssuer, issuer) {
			return true
		}
	}
	return false
}
