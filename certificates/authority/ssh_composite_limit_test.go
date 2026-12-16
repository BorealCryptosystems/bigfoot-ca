//go:build go1.27

// Copyright 2026 BorealCryptosystems. Licensed under Apache-2.0.

package authority

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
)

func TestSSHCompositeCertificateLimitBoundary(t *testing.T) {
	key, err := ssh.GenerateCompositeKey(ssh.KeyAlgoMLDSA44Ed25519)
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
	cert := &ssh.Certificate{Key: pub, Reserved: []byte("padding"), ValidPrincipals: []string{"host.example"}}
	if err := cert.SignCert(rand.Reader, caSigner); err != nil {
		t.Fatal(err)
	}
	limit := int64(len(cert.Marshal()))
	a := &Authority{config: &config.Config{AuthorityConfig: &config.AuthConfig{SSHCompositeCertificateLimitBytes: &limit}}}
	if err := a.checkSSHCompositeSize(cert); err != nil {
		t.Fatalf("certificate at limit rejected: %v", err)
	}
	cert.Reserved = append(cert.Reserved, 'x')
	if err := a.checkSSHCompositeSize(cert); err == nil {
		t.Fatal("certificate one byte above limit accepted")
	}
	_, classic, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	classicPub, err := ssh.NewPublicKey(classic.Public())
	if err != nil {
		t.Fatal(err)
	}
	cert.Key = classicPub
	if err := a.checkSSHCompositeSize(cert); err != nil {
		t.Fatalf("classical certificate changed by composite limit: %v", err)
	}
}

func TestSSHCompositeRekeyRejectsProfileChange(t *testing.T) {
	composite, err := ssh.GenerateCompositeKey(ssh.KeyAlgoMLDSA44Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	compositePub, err := ssh.NewPublicKey(composite.Public())
	if err != nil {
		t.Fatal(err)
	}
	_, classicPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	classicPub, err := ssh.NewPublicKey(classicPrivate.Public())
	if err != nil {
		t.Fatal(err)
	}
	old := &ssh.Certificate{Key: compositePub, CertType: ssh.HostCert,
		ValidAfter:  uint64(time.Now().Add(-time.Minute).Unix()),
		ValidBefore: uint64(time.Now().Add(time.Hour).Unix())}
	a := &Authority{}
	if _, _, err := a.rekeySSH(context.Background(), old, classicPub); err == nil || !strings.Contains(err.Error(), "retain the key algorithm") {
		t.Fatal("composite to classical rekey accepted")
	}
	old.Key = classicPub
	if _, _, err := a.rekeySSH(context.Background(), old, compositePub); err == nil || !strings.Contains(err.Error(), "retain the key algorithm") {
		t.Fatal("classical to composite rekey accepted")
	}
	other, err := ssh.GenerateCompositeKey(ssh.KeyAlgoMLDSA87P384)
	if err != nil {
		t.Fatal(err)
	}
	otherPub, err := ssh.NewPublicKey(other.Public())
	if err != nil {
		t.Fatal(err)
	}
	old.Key = compositePub
	if _, _, err := a.rekeySSH(context.Background(), old, otherPub); err == nil || !strings.Contains(err.Error(), "retain the key algorithm") {
		t.Fatal("44 to 87 rekey accepted")
	}
}
