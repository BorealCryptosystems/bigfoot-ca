//go:build go1.27

// Copyright 2026 BorealCryptosystems. Licensed under Apache-2.0.

package sshpop

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
)

func testCertificate(t *testing.T, algorithm string) (*ssh.Certificate, *ssh.CompositePrivateKey) {
	t.Helper()
	key, err := ssh.GenerateCompositeKey(algorithm)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	_, caKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caSigner, err := ssh.NewSignerFromKey(caKey)
	if err != nil {
		t.Fatal(err)
	}
	cert := &ssh.Certificate{Key: pub, CertType: ssh.HostCert, Serial: 8, ValidPrincipals: []string{"host.example"},
		ValidAfter:  uint64(time.Now().Add(-time.Minute).Unix()),
		ValidBefore: uint64(time.Now().Add(time.Hour).Unix())}
	if err := cert.SignCert(rand.Reader, caSigner); err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func TestCompositeToken(t *testing.T) {
	for _, algorithm := range []string{ssh.KeyAlgoMLDSA44Ed25519, ssh.KeyAlgoMLDSA87P384} {
		t.Run(algorithm, func(t *testing.T) {
			cert, key := testCertificate(t, algorithm)
			claims := jose.Claims{Issuer: "ssh-ca", Subject: "8", ID: "unique",
				Audience:  jose.Audience{"https://ca.example/ssh/renew#sshpop/ssh-ca"},
				NotBefore: jose.NewNumericDate(time.Now().Add(-time.Minute)),
				IssuedAt:  jose.NewNumericDate(time.Now()),
				Expiry:    jose.NewNumericDate(time.Now().Add(time.Minute))}
			compact, err := Sign(cert, key, claims, 24000, 4096)
			if err != nil {
				t.Fatal(err)
			}
			tok, err := Parse(compact, 65536, 24000, 4096)
			if err != nil || tok.Verify() != nil {
				t.Fatalf("valid token: %v", err)
			}
			if tok.Claims.Subject != claims.Subject || !IsComposite(compact, 24000) {
				t.Fatal("claims or composite routing mismatch")
			}
			if err := tok.Certificate.Key.Verify(tok.signed[len(domain):], &ssh.Signature{Format: cert.Key.Type(), Blob: tok.signature}); err == nil {
				t.Fatal("SSH signature without SSHPOP domain prefix accepted")
			}
			if _, err := Parse(compact, len(compact), 24000, 4096); err != nil {
				t.Fatalf("token at exact limit rejected: %v", err)
			}
			if _, err := Parse(compact, len(compact)-1, 24000, 4096); err == nil {
				t.Fatal("oversized token accepted")
			}
			other, err := ssh.GenerateCompositeKey(algorithm)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := Sign(cert, other, claims, 24000, 4096); err == nil {
				t.Fatal("key that does not match certificate accepted")
			}
			parts := strings.Split(compact, ".")
			sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
			sig[0] ^= 1
			parts[2] = base64.RawURLEncoding.EncodeToString(sig)
			bad, err := Parse(strings.Join(parts, "."), 65536, 24000, 4096)
			if err != nil || bad.Verify() == nil {
				t.Fatal("damaged component accepted")
			}
			parts = strings.Split(compact, ".")
			hb, _ := base64.RawURLEncoding.DecodeString(parts[0])
			var h map[string]any
			if err := json.Unmarshal(hb, &h); err != nil {
				t.Fatal(err)
			}
			h["alg"] = Algorithm44
			if algorithm == ssh.KeyAlgoMLDSA44Ed25519 {
				h["alg"] = Algorithm87
			}
			hb, _ = json.Marshal(h)
			parts[0] = base64.RawURLEncoding.EncodeToString(hb)
			if _, err := Parse(strings.Join(parts, "."), 65536, 24000, 4096); err == nil {
				t.Fatal("cross-profile algorithm accepted")
			}
			parts = strings.Split(compact, ".")
			hb, _ = base64.RawURLEncoding.DecodeString(parts[0])
			if err := json.Unmarshal(hb, &h); err != nil {
				t.Fatal(err)
			}
			h["b64"] = false
			hb, _ = json.Marshal(h)
			parts[0] = base64.RawURLEncoding.EncodeToString(hb)
			if _, err := Parse(strings.Join(parts, "."), 65536, 24000, 4096); err == nil {
				t.Fatal("unrecognized protected field accepted")
			}
			parts = strings.Split(compact, ".")
			hb, _ = base64.RawURLEncoding.DecodeString(parts[0])
			hb = append(hb[:len(hb)-1], []byte(`,"alg":"`+Algorithm44+`"}`)...)
			parts[0] = base64.RawURLEncoding.EncodeToString(hb)
			if _, err := Parse(strings.Join(parts, "."), 65536, 24000, 4096); err == nil {
				t.Fatal("duplicate protected field accepted")
			}
		})
	}
}

func TestOversizedCompositeHeaderRoutedToBoundedParser(t *testing.T) {
	large := header{Algorithm: Algorithm87, Type: "JWT", KeyID: "x", SSHPOP: strings.Repeat("A", 1<<20)}
	hb, err := json.Marshal(large)
	if err != nil {
		t.Fatal(err)
	}
	compact := base64.RawURLEncoding.EncodeToString(hb) + ".e30.sig"
	if !IsComposite(compact, DefaultCertificateLimit) {
		t.Fatal("oversized composite header bypassed bounded parser")
	}
	maxToken, _ := MaxTokenBytes(DefaultCertificateLimit)
	if _, err := Parse(compact, int(maxToken), int(DefaultCertificateLimit), int(DefaultCertificateLimit)); err == nil {
		t.Fatal("oversized composite token accepted")
	}
	if IsComposite("%%%._._", DefaultCertificateLimit) {
		t.Fatal("malformed header classified as composite")
	}
}
