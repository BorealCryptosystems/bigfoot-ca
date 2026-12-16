package sshutil

import (
	"bytes"
	"crypto"
	"crypto/dsa"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"

	"golang.org/x/crypto/ssh"
)

// An SSH DSA key has a 1024-bit modulus. This bound limits the entire
// authorized-key line, including its untrusted comment.
const maxDSAPublicKeyLineBytes = 64 << 10

type dsaFingerprintKey struct {
	public *dsa.PublicKey
	wire   []byte
}

func (k *dsaFingerprintKey) Type() string { return ssh.InsecureKeyAlgoDSA }

func (k *dsaFingerprintKey) Marshal() []byte { return append([]byte(nil), k.wire...) }

func (k *dsaFingerprintKey) CryptoPublicKey() crypto.PublicKey { return k.public }

func (k *dsaFingerprintKey) Verify([]byte, *ssh.Signature) error {
	return errors.New("DSA signature verification is unsupported")
}

func dsaFingerprintLine(in []byte) ([]byte, bool) {
	line := bytes.TrimSpace(in)
	if len(line) > maxDSAPublicKeyLineBytes || bytes.IndexAny(line, "\r\n") >= 0 {
		return nil, false
	}
	if hasDSAKeyType(line) {
		return line, true
	}

	// An authorized_keys line may have one options field before the key type.
	inQuote := false
	for i, b := range line {
		if b == '"' && (i == 0 || line[i-1] != '\\') {
			inQuote = !inQuote
		}
		if !inQuote && (b == ' ' || b == '\t') {
			key := bytes.TrimLeft(line[i:], " \t")
			return key, hasDSAKeyType(key)
		}
	}
	return nil, false
}

func hasDSAKeyType(line []byte) bool {
	const name = ssh.InsecureKeyAlgoDSA
	return len(line) > len(name) && string(line[:len(name)]) == name &&
		(line[len(name)] == ' ' || line[len(name)] == '\t')
}

func parseDSAFingerprintKey(in []byte) (ssh.PublicKey, string, error) {
	line := bytes.TrimSpace(in)
	if len(line) > maxDSAPublicKeyLineBytes || bytes.IndexAny(line, "\r\n") >= 0 {
		return nil, "", errors.New("invalid DSA public key line")
	}
	if !hasDSAKeyType(line) {
		return nil, "", errors.New("invalid DSA public key line")
	}
	remainder := bytes.TrimLeft(line[len(ssh.InsecureKeyAlgoDSA):], " \t")
	if len(remainder) == 0 {
		return nil, "", errors.New("invalid DSA public key line")
	}
	encoded := remainder
	comment := ""
	if end := bytes.IndexAny(remainder, " \t"); end >= 0 {
		encoded = remainder[:end]
		comment = string(bytes.TrimSpace(remainder[end:]))
	}
	wire, err := base64.StdEncoding.DecodeString(string(encoded))
	if err != nil {
		return nil, "", fmt.Errorf("invalid DSA public key encoding: %w", err)
	}
	var value struct {
		Name string
		P    *big.Int
		Q    *big.Int
		G    *big.Int
		Y    *big.Int
	}
	if err := ssh.Unmarshal(wire, &value); err != nil {
		return nil, "", fmt.Errorf("invalid DSA public key: %w", err)
	}
	if value.Name != ssh.InsecureKeyAlgoDSA || value.P == nil || value.Q == nil || value.G == nil || value.Y == nil ||
		value.P.Sign() <= 0 || value.Q.Sign() <= 0 || value.G.Sign() <= 0 || value.Y.Sign() <= 0 ||
		value.G.Cmp(value.P) >= 0 || value.Y.Cmp(value.P) >= 0 {
		return nil, "", errors.New("invalid DSA public key parameters")
	}
	public := &dsa.PublicKey{
		Parameters: dsa.Parameters{P: value.P, Q: value.Q, G: value.G},
		Y:          value.Y,
	}
	return &dsaFingerprintKey{public: public, wire: wire}, comment, nil
}
