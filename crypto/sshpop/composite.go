// Copyright 2026 BorealCryptosystems. Licensed under Apache-2.0.

// Package sshpop implements the composite signature envelope used by the
// existing SSH proof-of-possession routes of bigfoot-ca.
package sshpop

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
)

const (
	Algorithm44 = "sshpop-ssh-mldsa44-ed25519-v1"
	Algorithm87 = "sshpop-ssh-mldsa87-p384-v1"
	domain      = "bigfoot-ca SSHPOP composite v1\x00"
)

var errInvalid = errors.New("invalid composite SSHPOP token")

// Token is the parsed, untrusted envelope. Verify must succeed before its
// certificate or claims can authorize an operation.
type Token struct {
	Certificate *ssh.Certificate
	Claims      jose.Claims
	Algorithm   string
	KeyID       string
	signed      []byte
	signature   []byte
}

type header struct {
	Algorithm string `json:"alg"`
	Type      string `json:"typ"`
	KeyID     string `json:"kid"`
	SSHPOP    string `json:"sshpop"`
}

// AlgorithmForKey returns the private SSHPOP JWS algorithm for a composite
// SSH public key. An empty result means that the key is not supported here.
func AlgorithmForKey(key ssh.PublicKey) string {
	if key == nil {
		return ""
	}
	switch key.Type() {
	case ssh.KeyAlgoMLDSA44Ed25519:
		return Algorithm44
	case ssh.KeyAlgoMLDSA87P384:
		return Algorithm87
	default:
		return ""
	}
}

// IsComposite reports whether the protected header names a supported private
// SSHPOP algorithm. This is only a routing hint; it does not authenticate data.
func IsComposite(compact string, maxCertificateBytes int64) bool {
	part, _, ok := strings.Cut(compact, ".")
	maxToken, err := MaxTokenBytes(maxCertificateBytes)
	if !ok || err != nil {
		return false
	}
	if int64(len(part)) > maxToken {
		// Our canonical header starts with alg. A hostile oversized header
		// naming this algorithm must reach Parse, which rejects its length
		// before decoding. Keep the probe itself bounded.
		prefixLength := min(len(part), 256)
		prefixLength -= prefixLength % 4
		prefix, err := base64.RawURLEncoding.Strict().DecodeString(part[:prefixLength])
		if err != nil {
			return false
		}
		return bytes.HasPrefix(prefix, []byte(`{"alg":"`+Algorithm44+`"`)) ||
			bytes.HasPrefix(prefix, []byte(`{"alg":"`+Algorithm87+`"`))
	}
	data, err := base64.RawURLEncoding.Strict().DecodeString(part)
	if err != nil {
		return false
	}
	var h header
	if json.Unmarshal(data, &h) != nil {
		return false
	}
	return h.Algorithm == Algorithm44 || h.Algorithm == Algorithm87
}

// Sign creates a single protected, compact JWS with a private SSH composite
// algorithm. The domain prefix is part of the signed message; generic JOSE
// verifiers cannot verify this signature.
func Sign(cert *ssh.Certificate, key *ssh.CompositePrivateKey, claims any, maxCert, maxClaims int) (string, error) {
	if cert == nil || key == nil || maxCert <= 0 || maxClaims <= 0 {
		return "", errInvalid
	}
	alg := AlgorithmForKey(cert.Key)
	if alg == "" || key.Algorithm() != cert.Key.Type() {
		return "", errInvalid
	}
	certBytes := cert.Marshal()
	if len(certBytes) > maxCert {
		return "", fmt.Errorf("SSH composite certificate exceeds configured limit")
	}
	pub, err := ssh.NewPublicKey(key.Public())
	if err != nil || !bytes.Equal(pub.Marshal(), cert.Key.Marshal()) {
		return "", errInvalid
	}
	claimBytes, err := json.Marshal(claims)
	if err != nil || len(claimBytes) > maxClaims {
		return "", fmt.Errorf("SSH composite claims exceed configured limit")
	}
	h := header{Algorithm: alg, Type: "JWT", KeyID: ssh.FingerprintSHA256(cert.Key), SSHPOP: base64.StdEncoding.EncodeToString(certBytes)}
	hb, err := json.Marshal(h)
	if err != nil {
		return "", err
	}
	input := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(claimBytes)
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		return "", err
	}
	sig, err := signer.Sign(rand.Reader, []byte(domain+input))
	if err != nil || sig.Format != cert.Key.Type() {
		return "", errInvalid
	}
	compact := input + "." + base64.RawURLEncoding.EncodeToString(sig.Blob)
	maxToken, err := MaxTokenBytes(int64(maxCert))
	if err != nil || int64(len(compact)) > maxToken {
		return "", errInvalid
	}
	return compact, nil
}

// Parse validates the compact envelope and parses its untrusted claims. The
// configured limit applies before any base64 or JSON decoding.
func Parse(compact string, maxToken, maxCert, maxClaims int) (*Token, error) {
	if maxToken <= 0 || maxCert <= 0 || maxClaims <= 0 || len(compact) > maxToken {
		return nil, errInvalid
	}
	parts := strings.Split(compact, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return nil, errInvalid
	}
	hb, err := base64.RawURLEncoding.Strict().DecodeString(parts[0])
	if err != nil || len(hb) > maxToken {
		return nil, errInvalid
	}
	var h header
	if err := decodeUniqueObject(hb, &h); err != nil {
		return nil, errInvalid
	}
	var headerFields map[string]json.RawMessage
	if json.Unmarshal(hb, &headerFields) != nil || len(headerFields) != 4 {
		return nil, errInvalid
	}
	for _, field := range []string{"alg", "typ", "kid", "sshpop"} {
		if _, ok := headerFields[field]; !ok {
			return nil, errInvalid
		}
	}
	if h.Type != "JWT" || (h.Algorithm != Algorithm44 && h.Algorithm != Algorithm87) || h.KeyID == "" || h.SSHPOP == "" {
		return nil, errInvalid
	}
	certBytes, err := base64.StdEncoding.Strict().DecodeString(h.SSHPOP)
	if err != nil || len(certBytes) > maxCert {
		return nil, errInvalid
	}
	pub, err := ssh.ParsePublicKey(certBytes)
	if err != nil {
		return nil, errInvalid
	}
	cert, ok := pub.(*ssh.Certificate)
	if !ok || AlgorithmForKey(cert.Key) != h.Algorithm || h.KeyID != ssh.FingerprintSHA256(cert.Key) {
		return nil, errInvalid
	}
	cb, err := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	if err != nil || len(cb) > maxClaims {
		return nil, errInvalid
	}
	var claims jose.Claims
	if err := decodeUniqueObject(cb, &claims); err != nil || claims.ID == "" ||
		claims.Issuer == "" || claims.Subject == "" || len(claims.Audience) == 0 ||
		claims.Expiry == nil || claims.NotBefore == nil || claims.IssuedAt == nil {
		return nil, errInvalid
	}
	sig, err := base64.RawURLEncoding.Strict().DecodeString(parts[2])
	if err != nil || len(sig) == 0 || len(sig) > 4733 {
		return nil, errInvalid
	}
	return &Token{Certificate: cert, Claims: claims, Algorithm: h.Algorithm, KeyID: h.KeyID,
		signed: []byte(domain + parts[0] + "." + parts[1]), signature: sig}, nil
}

// Verify checks the SSH signature with both key components, with no fallback
// to a single component or a generic JOSE algorithm.
func (t *Token) Verify() error {
	if t == nil || t.Certificate == nil || t.Certificate.Key == nil {
		return errInvalid
	}
	if err := t.Certificate.Key.Verify(t.signed, &ssh.Signature{Format: t.Certificate.Key.Type(), Blob: t.signature}); err != nil {
		return errInvalid
	}
	return nil
}

func decodeUniqueObject(data []byte, target any) error {
	d := json.NewDecoder(bytes.NewReader(data))
	first, err := d.Token()
	if err != nil || first != json.Delim('{') {
		return errInvalid
	}
	keys := make(map[string]struct{})
	for d.More() {
		tok, err := d.Token()
		if err != nil {
			return errInvalid
		}
		key, ok := tok.(string)
		if !ok {
			return errInvalid
		}
		if _, exists := keys[key]; exists {
			return errInvalid
		}
		keys[key] = struct{}{}
		var value json.RawMessage
		if d.Decode(&value) != nil {
			return errInvalid
		}
	}
	if last, err := d.Token(); err != nil || last != json.Delim('}') {
		return errInvalid
	}
	if _, err := d.Token(); err != io.EOF {
		return errInvalid
	}
	return json.Unmarshal(data, target)
}
