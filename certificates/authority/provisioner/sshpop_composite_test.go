//go:build go1.27

// Copyright 2026 BorealCryptosystems. Licensed under Apache-2.0.

package provisioner

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/sshpop"
)

func compositeSSHPOPFixture(t *testing.T, algorithm, audience string) (*SSHPOP, *ssh.Certificate, *ssh.CompositePrivateKey, jose.Claims) {
	t.Helper()
	p, err := generateSSHPOP()
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.GenerateCompositeKey(algorithm)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	_, caPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caSigner, err := ssh.NewSignerFromKey(caPrivate)
	if err != nil {
		t.Fatal(err)
	}
	p.sshPubKeys.HostKeys = []ssh.PublicKey{caSigner.PublicKey()}
	cert := &ssh.Certificate{Key: pub, CertType: ssh.HostCert, Serial: 302,
		ValidPrincipals: []string{"host.example"},
		ValidAfter:      uint64(time.Now().Add(-time.Minute).Unix()),
		ValidBefore:     uint64(time.Now().Add(time.Hour).Unix())}
	if err := cert.SignCert(rand.Reader, caSigner); err != nil {
		t.Fatal(err)
	}
	claims := jose.Claims{Issuer: p.Name, Subject: strconv.FormatUint(cert.Serial, 10), ID: "unique-id",
		Audience: jose.Audience{audience}, IssuedAt: jose.NewNumericDate(time.Now()),
		NotBefore: jose.NewNumericDate(time.Now().Add(-time.Minute)),
		Expiry:    jose.NewNumericDate(time.Now().Add(time.Minute))}
	return p, cert, key, claims
}

func TestSSHPOPCompositeRenewAndRekey(t *testing.T) {
	for _, algorithm := range []string{ssh.KeyAlgoMLDSA44Ed25519, ssh.KeyAlgoMLDSA87P384} {
		t.Run(algorithm, func(t *testing.T) {
			for _, method := range []string{"renew", "rekey"} {
				audience := testAudiences.SSHRenew[0]
				if method == "rekey" {
					audience = testAudiences.SSHRekey[0]
				}
				p, cert, key, claims := compositeSSHPOPFixture(t, algorithm, audience)
				compact, err := sshpop.Sign(cert, key, claims, int(sshpop.DefaultCertificateLimit), int(sshpop.DefaultCertificateLimit))
				if err != nil {
					t.Fatal(err)
				}
				if method == "renew" {
					got, err := p.AuthorizeSSHRenew(context.Background(), compact)
					if err != nil || got.Serial != cert.Serial {
						t.Fatalf("renew rejected valid token: %v", err)
					}
				} else {
					got, _, err := p.AuthorizeSSHRekey(context.Background(), compact)
					if err != nil || got.Serial != cert.Serial {
						t.Fatalf("rekey rejected valid token: %v", err)
					}
				}
				if got, err := p.GetTokenID(compact); err != nil || got != claims.ID {
					t.Fatalf("token ID mismatch: %v", err)
				}
				parts := strings.Split(compact, ".")
				sig, err := base64.RawURLEncoding.DecodeString(parts[2])
				if err != nil {
					t.Fatal(err)
				}
				sig[len(sig)-1] ^= 1
				parts[2] = base64.RawURLEncoding.EncodeToString(sig)
				if _, err := p.authorizeToken(strings.Join(parts, "."), []string{audience}, true); err == nil {
					t.Fatal("damaged classical component accepted")
				}
				parts = strings.Split(compact, ".")
				hb, err := base64.RawURLEncoding.DecodeString(parts[0])
				if err != nil {
					t.Fatal(err)
				}
				var h map[string]any
				if err := json.Unmarshal(hb, &h); err != nil {
					t.Fatal(err)
				}
				h["alg"] = "ES256"
				hb, _ = json.Marshal(h)
				parts[0] = base64.RawURLEncoding.EncodeToString(hb)
				if _, err := p.authorizeToken(strings.Join(parts, "."), []string{audience}, true); err == nil {
					t.Fatal("classical JWS downgrade accepted")
				}
				for _, tc := range []struct {
					name   string
					change func(*jose.Claims)
				}{
					{"wrong issuer", func(c *jose.Claims) { c.Issuer = "wrong-issuer" }},
					{"wrong audience", func(c *jose.Claims) { c.Audience = jose.Audience{"https://other.example/ssh/renew"} }},
					{"missing jti", func(c *jose.Claims) { c.ID = "" }},
				} {
					badClaims := claims
					tc.change(&badClaims)
					badToken, err := sshpop.Sign(cert, key, badClaims, int(sshpop.DefaultCertificateLimit), int(sshpop.DefaultCertificateLimit))
					if err != nil {
						t.Fatal(err)
					}
					if _, err := p.authorizeToken(badToken, []string{audience}, true); err == nil {
						t.Fatalf("%s accepted", tc.name)
					}
				}
				claims.Subject = "other-serial"
				wrongSubject, err := sshpop.Sign(cert, key, claims, int(sshpop.DefaultCertificateLimit), int(sshpop.DefaultCertificateLimit))
				if err != nil {
					t.Fatal(err)
				}
				if _, err := p.authorizeToken(wrongSubject, []string{audience}, true); err == nil {
					t.Fatal("subject mismatch accepted")
				}
			}
		})
	}
}

func TestSSHPOPCompositeRevoke(t *testing.T) {
	for _, algorithm := range []string{ssh.KeyAlgoMLDSA44Ed25519, ssh.KeyAlgoMLDSA87P384} {
		t.Run(algorithm, func(t *testing.T) {
			audience := testAudiences.SSHRevoke[0]
			p, cert, key, claims := compositeSSHPOPFixture(t, algorithm, audience)
			compact, err := sshpop.Sign(cert, key, claims, int(sshpop.DefaultCertificateLimit), int(sshpop.DefaultCertificateLimit))
			if err != nil {
				t.Fatal(err)
			}
			if err := p.AuthorizeSSHRevoke(context.Background(), compact); err != nil {
				t.Fatalf("valid revocation proof rejected: %v", err)
			}
			claims.Subject = "other-serial"
			wrongSubject, err := sshpop.Sign(cert, key, claims, int(sshpop.DefaultCertificateLimit), int(sshpop.DefaultCertificateLimit))
			if err != nil {
				t.Fatal(err)
			}
			if err := p.AuthorizeSSHRevoke(context.Background(), wrongSubject); err == nil {
				t.Fatal("revocation with wrong serial accepted")
			}
		})
	}
}
