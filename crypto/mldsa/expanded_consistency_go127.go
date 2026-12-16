//go:build go1.27

// The NTT, matrix expansion, and private-key layout below follow FIPS 204 and
// CIRCL v1.6.5 (Copyright (c) 2019 Cloudflare). The CIRCL BSD notice is in
// CIRCL_LICENSE. This code validates imported keys; it does not sign.
package mldsa

import (
	"math/bits"

	"golang.org/x/crypto/sha3"
)

const (
	validationQ          = uint32(8380417)
	validationQInverse   = uint64(4236238847)
	validationROver256   = uint64(41978)
	validationMontgomery = uint32(4193792)
	validationRoot       = uint64(1753)
	validationRootInv    = uint64(731434)
	validationN          = 256
	validationD          = 13
	validationT0Bytes    = validationN * validationD / 8
	validationT1Bytes    = validationN * 10 / 8
)

type validationPoly [validationN]uint32

type validationTables struct {
	forward [validationN]uint32
	inverse [validationN]uint32
}

// expandedKeyConsistent checks the low and high bits of A*s1+s2 against the
// encoded t0 and the CIRCL-derived public key. It is called only after the
// coefficient ranges, exact key length, and public-key hash have been checked.
func expandedKeyConsistent(params Parameters, encoded, publicBytes []byte) bool {
	var k, l, eta, secretBits int
	switch params.String() {
	case "ML-DSA-44":
		k, l, eta, secretBits = 4, 4, 2, 3
	case "ML-DSA-65":
		k, l, eta, secretBits = 6, 5, 4, 4
	case "ML-DSA-87":
		k, l, eta, secretBits = 8, 7, 2, 3
	default:
		return false
	}
	const prefix = 32 + 32 + 64
	secretPolyBytes := validationN * secretBits / 8
	s1Offset := prefix
	s2Offset := s1Offset + l*secretPolyBytes
	t0Offset := s2Offset + k*secretPolyBytes
	if len(encoded) != t0Offset+k*validationT0Bytes ||
		len(publicBytes) != 32+k*validationT1Bytes {
		return false
	}

	tables := makeValidationTables()
	var s1hat [7]validationPoly
	for j := 0; j < l; j++ {
		s1hat[j] = unpackValidationSecret(encoded[s1Offset+j*secretPolyBytes:], eta, secretBits)
		forwardValidationNTT(&s1hat[j], &tables)
	}

	var different uint32
	for i := 0; i < k; i++ {
		var sum validationPoly
		for j := 0; j < l; j++ {
			a := deriveValidationMatrixPoly(encoded[:32], i, j)
			for n := range sum {
				product := validationMontReduce(uint64(a[n]) * uint64(s1hat[j][n]))
				sum[n] += product
			}
		}
		for n := range sum {
			sum[n] = validationReduceLe2Q(sum[n])
		}
		inverseValidationNTT(&sum, &tables)
		s2 := unpackValidationSecret(encoded[s2Offset+i*secretPolyBytes:], eta, secretBits)
		t0 := encoded[t0Offset+i*validationT0Bytes : t0Offset+(i+1)*validationT0Bytes]
		t1 := publicBytes[32+i*validationT1Bytes : 32+(i+1)*validationT1Bytes]
		for n := range sum {
			value := validationNormalize(sum[n] + s2[n])
			high := (value + (1 << (validationD - 1)) - 1) >> validationD
			low := int32(value) - int32(high<<validationD)
			packedLow := uint32((1 << (validationD - 1)) - low)
			different |= packedLow ^ validationPackedField(t0, n, validationD)
			different |= high ^ validationPackedField(t1, n, 10)
		}
	}
	return different == 0
}

func unpackValidationSecret(data []byte, eta, width int) (result validationPoly) {
	for n := range result {
		result[n] = validationQ + uint32(eta) - validationPackedField(data, n, width)
	}
	return
}

// validationPackedField reads a fixed-width little-endian bit field. The
// caller has already checked the full input length.
func validationPackedField(data []byte, index, width int) uint32 {
	bitOffset := index * width
	position := bitOffset / 8
	shift := bitOffset % 8
	word := uint32(data[position])
	if position+1 < len(data) {
		word |= uint32(data[position+1]) << 8
	}
	if position+2 < len(data) {
		word |= uint32(data[position+2]) << 16
	}
	return (word >> shift) & ((1 << width) - 1)
}

func deriveValidationMatrixPoly(rho []byte, row, column int) (result validationPoly) {
	var input [34]byte
	copy(input[:32], rho)
	input[32], input[33] = byte(column), byte(row)
	shake := sha3.NewShake128()
	_, _ = shake.Write(input[:])
	var buffer [168]byte
	for filled := 0; filled < validationN; {
		_, _ = shake.Read(buffer[:])
		for offset := 0; offset < len(buffer) && filled < validationN; offset += 3 {
			value := (uint32(buffer[offset]) |
				uint32(buffer[offset+1])<<8 |
				uint32(buffer[offset+2])<<16) & 0x7fffff
			if value < validationQ {
				result[filled] = value
				filled++
			}
		}
	}
	return
}

func makeValidationTables() (tables validationTables) {
	var powers, inversePowers [validationN + 1]uint32
	powers[0], inversePowers[0] = validationMontgomery, validationMontgomery
	for n := 1; n <= validationN; n++ {
		powers[n] = uint32(uint64(powers[n-1]) * validationRoot % uint64(validationQ))
		inversePowers[n] = uint32(uint64(inversePowers[n-1]) * validationRootInv % uint64(validationQ))
	}
	for n := 0; n < validationN; n++ {
		reversed := int(bits.Reverse8(uint8(n)))
		tables.forward[n] = powers[reversed]
		reversedInverse := int(bits.Reverse8(uint8(validationN - 1 - n)))
		tables.inverse[n] = inversePowers[validationN-reversedInverse]
	}
	return
}

func forwardValidationNTT(poly *validationPoly, tables *validationTables) {
	index := 0
	for length := validationN / 2; length > 0; length >>= 1 {
		for offset := 0; offset < validationN-length; offset += 2 * length {
			index++
			zeta := uint64(tables.forward[index])
			for n := offset; n < offset+length; n++ {
				product := validationMontReduce(zeta * uint64(poly[n+length]))
				poly[n+length] = poly[n] + (2*validationQ - product)
				poly[n] += product
			}
		}
	}
}

func inverseValidationNTT(poly *validationPoly, tables *validationTables) {
	index := 0
	for length := 1; length < validationN; length <<= 1 {
		for offset := 0; offset < validationN-length; offset += 2 * length {
			zeta := uint64(tables.inverse[index])
			index++
			for n := offset; n < offset+length; n++ {
				value := poly[n]
				poly[n] = value + poly[n+length]
				value += 256*validationQ - poly[n+length]
				poly[n+length] = validationMontReduce(zeta * uint64(value))
			}
		}
	}
	for n := range poly {
		poly[n] = validationMontReduce(validationROver256 * uint64(poly[n]))
	}
}

func validationMontReduce(value uint64) uint32 {
	multiplier := (value * validationQInverse) & 0xffffffff
	return uint32((value + multiplier*uint64(validationQ)) >> 32)
}

func validationReduceLe2Q(value uint32) uint32 {
	high := value >> 23
	low := value & 0x7fffff
	return low + (high << 13) - high
}

func validationNormalize(value uint32) uint32 {
	value = validationReduceLe2Q(value)
	if value >= validationQ {
		value -= validationQ
	}
	return value
}
