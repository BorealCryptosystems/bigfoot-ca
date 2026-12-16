package composite

import (
	"bytes"
	"crypto/elliptic"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"time"
	"unicode/utf8"
)

var ErrDER = errors.New("invalid composite DER object")

// DERLimits is a caller-selected resource contract for untrusted ASN.1.
// All fields must be positive. MaxElements counts every nested TLV.
type DERLimits struct {
	MaxBytes    int
	MaxDepth    int
	MaxElements int
}

type derElement struct {
	tag   byte
	full  []byte
	value []byte
}

func (limits DERLimits) check(size int) error {
	if limits.MaxBytes <= 0 || limits.MaxDepth <= 0 || limits.MaxElements <= 0 || size > limits.MaxBytes {
		return ErrDER
	}
	return nil
}

func readElement(input []byte) (derElement, []byte, error) {
	if len(input) < 2 || input[0]&0x1f == 0x1f {
		return derElement{}, nil, ErrDER
	}
	lengthByte := input[1]
	header := 2
	var length int
	if lengthByte < 0x80 {
		length = int(lengthByte)
	} else {
		count := int(lengthByte & 0x7f)
		if count == 0 || count > 4 || len(input) < 2+count || input[2] == 0 {
			return derElement{}, nil, ErrDER
		}
		header += count
		for _, b := range input[2:header] {
			length = length<<8 | int(b)
		}
		if length < 128 {
			return derElement{}, nil, ErrDER
		}
	}
	if length > len(input)-header {
		return derElement{}, nil, ErrDER
	}
	end := header + length
	return derElement{tag: input[0], full: input[:end], value: input[header:end]}, input[end:], nil
}

func validateDER(input []byte, limits DERLimits) error {
	if err := limits.check(len(input)); err != nil {
		return err
	}
	count := 0
	return validateElements(input, 1, limits, &count, true)
}

func validateElements(input []byte, depth int, limits DERLimits, count *int, one bool) error {
	if depth > limits.MaxDepth || one && len(input) == 0 {
		return ErrDER
	}
	seen := 0
	for len(input) != 0 {
		el, rest, err := readElement(input)
		if err != nil {
			return fmt.Errorf("%w: TLV at depth %d", ErrDER, depth)
		}
		*count++
		if *count > limits.MaxElements {
			return ErrDER
		}
		seen++
		if err := validatePrimitive(el); err != nil {
			return fmt.Errorf("%w: primitive tag %x at depth %d", ErrDER, el.tag, depth)
		}
		if el.tag&0x20 != 0 {
			if el.tag == 0x31 && !orderedSet(el.value) {
				return fmt.Errorf("%w: SET order at depth %d", ErrDER, depth)
			}
			if err := validateElements(el.value, depth+1, limits, count, false); err != nil {
				return fmt.Errorf("tag %x: %w", el.tag, err)
			}
		}
		input = rest
	}
	if one && seen != 1 {
		return ErrDER
	}
	return nil
}

func orderedSet(input []byte) bool {
	var previous []byte
	for len(input) != 0 {
		el, rest, err := readElement(input)
		if err != nil || previous != nil && bytes.Compare(previous, el.full) > 0 {
			return false
		}
		previous = el.full
		input = rest
	}
	return true
}

func validatePrimitive(el derElement) error {
	if el.tag&0xc0 != 0 {
		return nil
	}
	tag := el.tag & 0x1f
	if tag == 0 || tag == 15 || tag == asn1.TagSequence && el.tag&0x20 == 0 ||
		tag == asn1.TagSet && el.tag&0x20 == 0 {
		return ErrDER
	}
	if el.tag&0x20 != 0 {
		if tag != asn1.TagSequence && tag != asn1.TagSet {
			return ErrDER
		}
		return nil
	}
	switch tag {
	case asn1.TagBoolean:
		if len(el.value) != 1 || (el.value[0] != 0 && el.value[0] != 0xff) {
			return ErrDER
		}
	case asn1.TagInteger, asn1.TagEnum:
		if len(el.value) == 0 || len(el.value) > 1 &&
			(el.value[0] == 0 && el.value[1]&0x80 == 0 || el.value[0] == 0xff && el.value[1]&0x80 != 0) {
			return ErrDER
		}
	case asn1.TagBitString:
		if len(el.value) == 0 || el.value[0] > 7 || len(el.value) == 1 && el.value[0] != 0 {
			return ErrDER
		}
		if len(el.value) > 1 && el.value[len(el.value)-1]&((1<<el.value[0])-1) != 0 {
			return ErrDER
		}
	case asn1.TagNull:
		if len(el.value) != 0 {
			return ErrDER
		}
	case asn1.TagOID:
		if !canonicalOID(el.value) {
			return ErrDER
		}
	case asn1.TagUTCTime, asn1.TagGeneralizedTime:
		if !canonicalTime(tag, el.value) {
			return ErrDER
		}
	case asn1.TagUTF8String:
		if !utf8.Valid(el.value) {
			return ErrDER
		}
	case asn1.TagIA5String:
		for _, b := range el.value {
			if b > 0x7f {
				return ErrDER
			}
		}
	case asn1.TagPrintableString:
		for _, b := range el.value {
			if !printableCharacter(b) {
				return ErrDER
			}
		}
	case 13: // RELATIVE-OID
		if !canonicalOID(el.value) {
			return ErrDER
		}
	}
	return nil
}

func canonicalOID(value []byte) bool {
	if len(value) == 0 {
		return false
	}
	atStart := true
	for _, b := range value {
		if atStart && b == 0x80 {
			return false
		}
		atStart = b&0x80 == 0
	}
	return atStart
}

func canonicalTime(tag byte, value []byte) bool {
	if tag == asn1.TagUTCTime {
		if len(value) != 13 || value[12] != 'Z' {
			return false
		}
		for _, b := range value[:12] {
			if b < '0' || b > '9' {
				return false
			}
		}
		year, err := strconv.Atoi(string(value[:2]))
		if err != nil {
			return false
		}
		if year >= 50 {
			year += 1900
		} else {
			year += 2000
		}
		full := fmt.Sprintf("%04d%s", year, value[2:])
		parsed, err := time.Parse("20060102150405Z", full)
		return err == nil && parsed.UTC().Format("20060102150405Z") == full
	}
	if len(value) != 15 || value[14] != 'Z' {
		return false
	}
	for _, b := range value[:14] {
		if b < '0' || b > '9' {
			return false
		}
	}
	parsed, err := time.Parse("20060102150405Z", string(value))
	return err == nil && parsed.UTC().Format("20060102150405Z") == string(value)
}

func printableCharacter(b byte) bool {
	if b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' || b >= '0' && b <= '9' {
		return true
	}
	return bytes.IndexByte([]byte(" '()+,-./:=?"), b) >= 0
}

func validateExtensions(der []byte) error {
	outer, rest, err := readElement(der)
	if err != nil || len(rest) != 0 || outer.tag != 0x30 {
		return ErrDER
	}
	extensions, err := splitSequence(outer.full)
	if err != nil || len(extensions) == 0 {
		return ErrDER
	}
	seen := make(map[string]struct{}, len(extensions))
	for _, extension := range extensions {
		fields, err := splitSequence(extension.full)
		if err != nil || len(fields) < 2 || len(fields) > 3 || fields[0].tag != 0x06 ||
			fields[len(fields)-1].tag != 0x04 {
			return ErrDER
		}
		if len(fields) == 3 && (fields[1].tag != 0x01 || !bytes.Equal(fields[1].value, []byte{0xff})) {
			return ErrDER
		}
		key := string(fields[0].full)
		if _, exists := seen[key]; exists {
			return ErrDER
		}
		seen[key] = struct{}{}
	}
	return nil
}

func splitSequence(input []byte) ([]derElement, error) {
	outer, rest, err := readElement(input)
	if err != nil || len(rest) != 0 || outer.tag != 0x30 {
		return nil, ErrDER
	}
	var elements []derElement
	for content := outer.value; len(content) != 0; {
		el, next, err := readElement(content)
		if err != nil {
			return nil, err
		}
		elements = append(elements, el)
		content = next
	}
	return elements, nil
}

func sequence(parts ...[]byte) ([]byte, error) {
	var size int
	for _, part := range parts {
		if len(part) > int(^uint(0)>>1)-size || uint64(len(part)) > (1<<32)-1-uint64(size) {
			return nil, ErrDER
		}
		size += len(part)
	}
	content := make([]byte, 0, size)
	for _, part := range parts {
		content = append(content, part...)
	}
	return wrapDER(0x30, content), nil
}

func wrapDER(tag byte, content []byte) []byte {
	length := len(content)
	out := make([]byte, 0, length+6)
	out = append(out, tag)
	if length < 128 {
		out = append(out, byte(length))
	} else {
		var encoded [4]byte
		n := 0
		for v := length; v > 0; v >>= 8 {
			encoded[3-n] = byte(v)
			n++
		}
		out = append(out, byte(0x80|n))
		out = append(out, encoded[4-n:]...)
	}
	return append(out, content...)
}

func algorithmDER(profile Profile) ([]byte, error) {
	oid, err := profile.OID()
	if err != nil {
		return nil, err
	}
	encoded, err := asn1.Marshal(oid)
	if err != nil {
		return nil, fmt.Errorf("encode composite OID: %w", err)
	}
	return sequence(encoded)
}

func parseAlgorithm(der []byte) (Profile, error) {
	parts, err := splitSequence(der)
	if err != nil || len(parts) != 1 || parts[0].tag != 0x06 {
		return 0, ErrDER
	}
	var oid asn1.ObjectIdentifier
	rest, err := asn1.Unmarshal(parts[0].full, &oid)
	if err != nil || len(rest) != 0 {
		return 0, ErrDER
	}
	return ProfileFromOID(oid)
}

func bitString(raw []byte) []byte {
	content := make([]byte, 1, len(raw)+1)
	content = append(content, raw...)
	return wrapDER(0x03, content)
}

func parseAlignedBits(el derElement) ([]byte, error) {
	if el.tag != 0x03 || len(el.value) < 2 || el.value[0] != 0 {
		return nil, ErrDER
	}
	return append([]byte(nil), el.value[1:]...), nil
}

func validateImplicitBits(value []byte) error {
	if len(value) == 0 || value[0] > 7 || len(value) == 1 && value[0] != 0 {
		return ErrDER
	}
	if len(value) > 1 && value[len(value)-1]&((1<<value[0])-1) != 0 {
		return ErrDER
	}
	return nil
}

func validateSignature(profile Profile, signature []byte) error {
	spec, err := profile.spec()
	if err != nil || len(signature) <= spec.sigSize {
		return ErrDER
	}
	traditional := signature[spec.sigSize:]
	if profile == MLDSA44Ed25519 {
		if len(traditional) != 64 {
			return ErrDER
		}
		return nil
	}
	if len(traditional) > 2*spec.curveBytes+8 {
		return ErrDER
	}
	if err := validateDER(traditional, DERLimits{MaxBytes: 2*spec.curveBytes + 8, MaxDepth: 2, MaxElements: 3}); err != nil {
		return ErrDER
	}
	var pair struct{ R, S *big.Int }
	rest, err := asn1.Unmarshal(traditional, &pair)
	if err != nil || len(rest) != 0 || pair.R == nil || pair.S == nil ||
		pair.R.Sign() <= 0 || pair.S.Sign() <= 0 {
		return ErrDER
	}
	var order *big.Int
	if profile == MLDSA65P256 {
		order = elliptic.P256().Params().N
	} else {
		order = elliptic.P384().Params().N
	}
	if pair.R.Cmp(order) >= 0 || pair.S.Cmp(order) >= 0 {
		return ErrDER
	}
	return nil
}
