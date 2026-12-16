//go:build go1.27

// Copyright 2026 BorealCryptosystems.
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"strconv"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/sshpop"
	"golang.org/x/crypto/ssh"
)

func TestAuthorityRevokeCompositeSSHPOPDispatch(t *testing.T) {
	for _, algorithm := range []string{ssh.KeyAlgoMLDSA44Ed25519, ssh.KeyAlgoMLDSA87P384} {
		t.Run(algorithm, func(t *testing.T) {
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
			cert := &ssh.Certificate{
				Key: pub, CertType: ssh.HostCert, Serial: 302,
				ValidPrincipals: []string{"host.example"},
				ValidAfter:      uint64(time.Now().Add(-time.Minute).Unix()),
				ValidBefore:     uint64(time.Now().Add(time.Hour).Unix()),
			}
			if err := cert.SignCert(rand.Reader, caSigner); err != nil {
				t.Fatal(err)
			}
			serial := strconv.FormatUint(cert.Serial, 10)
			claims := jose.Claims{
				Issuer: "sshpop", Subject: serial, ID: "unique-id",
				Audience:  jose.Audience{"https://ca.example/ssh/revoke"},
				IssuedAt:  jose.NewNumericDate(time.Now()),
				NotBefore: jose.NewNumericDate(time.Now().Add(-time.Minute)),
				Expiry:    jose.NewNumericDate(time.Now().Add(time.Minute)),
			}
			token, err := sshpop.Sign(cert, key, claims, int(sshpop.DefaultCertificateLimit), int(sshpop.DefaultCertificateLimit))
			if err != nil {
				t.Fatal(err)
			}
			revoked := false
			a := testAuthority(t, WithDatabase(&db.MockAuthDB{
				MRevokeSSH: func(rci *db.RevokedCertificateInfo) error {
					revoked = true
					if rci.Serial != serial || rci.TokenID != claims.ID {
						t.Errorf("wrong revocation identity: serial=%q tokenID=%q", rci.Serial, rci.TokenID)
					}
					return nil
				},
			}))
			sshContext := provisioner.NewContextWithMethod(context.Background(), provisioner.SSHRevokeMethod)
			if err := a.Revoke(sshContext, &RevokeOptions{Serial: "other-serial", OTT: token}); err == nil {
				t.Fatal("wrong request serial accepted")
			}
			if revoked {
				t.Fatal("wrong serial reached revocation storage")
			}
			if err := a.Revoke(context.Background(), &RevokeOptions{Serial: serial, OTT: token}); err == nil {
				t.Fatal("composite SSHPOP accepted on non-SSH route")
			}
			if revoked {
				t.Fatal("wrong route reached revocation storage")
			}
			if err := a.Revoke(sshContext, &RevokeOptions{Serial: serial, OTT: token}); err != nil {
				t.Fatalf("valid SSH route rejected: %v", err)
			}
			if !revoked {
				t.Fatal("valid SSH route did not reach revocation storage")
			}
		})
	}
}
