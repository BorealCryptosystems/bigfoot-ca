// Package localkey stores a complete composite signing key in one encrypted
// PKCS#8 PEM file. It does not rotate, copy, or back up private keys.
package localkey

import (
	"bytes"
	"encoding/asn1"
	"encoding/pem"
	"errors"
)

const (
	// MaxPEMBytes bounds the complete, canonical encrypted PEM file.
	// The largest suite contains a 4096-bit two-prime RSA CRT key.
	MaxPEMBytes    = 4096
	maxPEMBytes    = MaxPEMBytes
	maxCipherBytes = 2560
	minCipherBytes = 96
	iterations     = 600000
)

var (
	ErrFormat      = errors.New("invalid encrypted composite key format")
	ErrSecretOrKey = errors.New("composite key cannot be unlocked or does not match the expected identity")
	ErrPassword    = errors.New("composite key password is required")
)

type pkcs8PRF struct {
	Algorithm asn1.ObjectIdentifier
	NullParam asn1.RawValue
}

type pkcs8KDFParameters struct {
	Salt           []byte
	IterationCount int
	PRF            pkcs8PRF `asn1:"optional"`
}

type pkcs8KDF struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters pkcs8KDFParameters
}

type pkcs8Encryption struct {
	Algorithm asn1.ObjectIdentifier
	IV        []byte
}

type pkcs8PBES2Parameters struct {
	KDF        pkcs8KDF
	Encryption pkcs8Encryption
}

type pkcs8Algorithm struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters pkcs8PBES2Parameters
}

type encryptedPKCS8 struct {
	Algorithm  pkcs8Algorithm
	Ciphertext []byte
}

var (
	oidPBES2      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}
	oidPBKDF2     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12}
	oidHMACSHA256 = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 9}
	oidAES256CBC  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}
)

func encryptedBlock(input []byte) (*pem.Block, error) {
	if len(input) > maxPEMBytes {
		return nil, ErrFormat
	}
	block, rest := pem.Decode(input)
	if block == nil || block.Type != "ENCRYPTED PRIVATE KEY" ||
		len(block.Headers) != 0 || len(rest) != 0 ||
		!bytes.Equal(input, pem.EncodeToMemory(block)) {
		return nil, ErrFormat
	}
	if err := validateEncryptedDER(block.Bytes); err != nil {
		return nil, err
	}
	return block, nil
}

func validateEncryptedDER(der []byte) error {
	if len(der) < 199 || len(der) > maxCipherBytes+106 {
		return ErrFormat
	}
	var encoded encryptedPKCS8
	rest, err := asn1.Unmarshal(der, &encoded)
	if err != nil || len(rest) != 0 {
		return ErrFormat
	}
	params := encoded.Algorithm.Parameters
	if !encoded.Algorithm.Algorithm.Equal(oidPBES2) ||
		!params.KDF.Algorithm.Equal(oidPBKDF2) ||
		!params.KDF.Parameters.PRF.Algorithm.Equal(oidHMACSHA256) ||
		!bytes.Equal(params.KDF.Parameters.PRF.NullParam.FullBytes, []byte{0x05, 0x00}) ||
		params.KDF.Parameters.IterationCount != iterations ||
		len(params.KDF.Parameters.Salt) != 16 ||
		!params.Encryption.Algorithm.Equal(oidAES256CBC) ||
		len(params.Encryption.IV) != 16 {
		return ErrFormat
	}
	if n := len(encoded.Ciphertext); n < minCipherBytes || n > maxCipherBytes || n%16 != 0 {
		return ErrFormat
	}
	canonical, err := asn1.Marshal(encoded)
	if err != nil || !bytes.Equal(canonical, der) {
		return ErrFormat
	}
	return nil
}
