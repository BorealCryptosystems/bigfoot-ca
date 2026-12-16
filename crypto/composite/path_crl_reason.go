package composite

// pathReasonMask uses the RFC 5280 ReasonFlags bit positions. Bit zero
// (unused) is never set; unspecified is an entry reason, not a coverage bit.
type pathReasonMask uint16

const pathAllReasons pathReasonMask = 0x1fe

// readPathReasonFlags decodes the content octets of an IMPLICIT BIT STRING.
// DER requires a minimal named-bit encoding, including zero unused bits.
func readPathReasonFlags(content []byte) (pathReasonMask, error) {
	if len(content) < 2 || len(content) > 3 || content[0] > 7 {
		return 0, ErrChain
	}
	unused := content[0]
	bits := content[1:]
	if bits[0]&0x80 != 0 || bits[len(bits)-1] == 0 ||
		bits[len(bits)-1]&byte((1<<unused)-1) != 0 ||
		bits[len(bits)-1]&byte(1<<unused) == 0 {
		return 0, ErrChain
	}
	if len(bits) == 2 && (unused != 7 || bits[1] != 0x80) {
		return 0, ErrChain
	}
	var mask pathReasonMask
	bitLength := len(bits)*8 - int(unused)
	for bit := 1; bit <= 8 && bit < bitLength; bit++ {
		if bits[bit/8]&byte(0x80>>(bit%8)) != 0 {
			mask |= 1 << bit
		}
	}
	if mask == 0 {
		return 0, ErrChain
	}
	return mask, nil
}
