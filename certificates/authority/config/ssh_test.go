package config

import (
	"errors"
	"reflect"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/smallstep/assert"
	"golang.org/x/crypto/ssh"
)

func TestSSHPublicKey_Validate(t *testing.T) {
	key, err := jose.GenerateJWK("EC", "P-256", "", "sig", "", 0)
	assert.FatalError(t, err)

	type fields struct {
		Type      string
		Federated bool
		Key       jose.JSONWebKey
	}
	tests := []struct {
		name    string
		fields  fields
		wantErr bool
	}{
		{"user", fields{"user", true, key.Public()}, false},
		{"host", fields{"host", false, key.Public()}, false},
		{"empty", fields{"", true, key.Public()}, true},
		{"badType", fields{"bad", false, key.Public()}, true},
		{"badKey", fields{"user", false, *key}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			k := &SSHPublicKey{
				Type:      tt.fields.Type,
				Federated: tt.fields.Federated,
				Key:       tt.fields.Key,
			}
			if err := k.Validate(); (err != nil) != tt.wantErr {
				t.Errorf("SSHPublicKey.Validate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestSSHPublicKeyCompositeAuthorizedKey(t *testing.T) {
	for _, algorithm := range []string{ssh.KeyAlgoMLDSA44Ed25519, ssh.KeyAlgoMLDSA87P384} {
		t.Run(algorithm, func(t *testing.T) {
			private, err := ssh.GenerateCompositeKey(algorithm)
			if errors.Is(err, errors.ErrUnsupported) {
				t.Skip("SSH composite requires Go 1.27")
			}
			if err != nil {
				t.Fatal(err)
			}
			public, err := ssh.NewPublicKey(private.Public())
			if err != nil {
				t.Fatal(err)
			}
			line := string(ssh.MarshalAuthorizedKey(public))
			config := &SSHPublicKey{Type: "host", AuthorizedKey: line}
			if err := config.Validate(); err != nil || !reflect.DeepEqual(config.PublicKey().Marshal(), public.Marshal()) {
				t.Fatalf("valid composite CA public key: %v", err)
			}
			for _, bad := range []string{
				"from=\"host\" " + line,
				line + line,
				"ssh-mldsa87-p384 invalid-base64",
			} {
				if err := (&SSHPublicKey{Type: "host", AuthorizedKey: bad}).Validate(); err == nil {
					t.Errorf("accepted invalid authorizedKey %q", bad)
				}
			}
			key, err := jose.GenerateJWK("EC", "P-256", "", "sig", "", 0)
			if err != nil {
				t.Fatal(err)
			}
			if err := (&SSHPublicKey{Type: "host", Key: key.Public(), AuthorizedKey: line}).Validate(); err == nil {
				t.Error("accepted both JWK and authorizedKey")
			}
		})
	}
}

func TestSSHPublicKey_PublicKey(t *testing.T) {
	key, err := jose.GenerateJWK("EC", "P-256", "", "sig", "", 0)
	assert.FatalError(t, err)
	pub, err := ssh.NewPublicKey(key.Public().Key)
	assert.FatalError(t, err)

	type fields struct {
		publicKey ssh.PublicKey
	}
	tests := []struct {
		name   string
		fields fields
		want   ssh.PublicKey
	}{
		{"ok", fields{pub}, pub},
		{"nil", fields{nil}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			k := &SSHPublicKey{
				publicKey: tt.fields.publicKey,
			}
			if got := k.PublicKey(); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("SSHPublicKey.PublicKey() = %v, want %v", got, tt.want)
			}
		})
	}
}
