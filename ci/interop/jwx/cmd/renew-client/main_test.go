package main

import (
	"testing"

	compsig "github.com/jwx-go/compsig/v4"
)

func TestAlgorithm(t *testing.T) {
	for _, name := range []string{
		compsig.MLDSA44Ed25519().String(),
		compsig.MLDSA65ES256().String(),
		compsig.MLDSA87ES384().String(),
	} {
		got, err := algorithm(name)
		if err != nil || got.String() != name {
			t.Fatalf("algorithm %q: %v", name, err)
		}
	}
	if _, err := algorithm("RS256"); err == nil {
		t.Fatal("unsupported algorithm accepted")
	}
}

func TestValidateLoopbackURL(t *testing.T) {
	for _, raw := range []string{
		"https://127.0.0.1:1234/renew",
		"https://[::1]:1234/renew",
	} {
		if err := validateLoopbackURL(raw); err != nil {
			t.Fatalf("valid loopback URL refused: %v", err)
		}
	}
	for _, raw := range []string{
		"http://127.0.0.1:1234/renew",
		"https://192.0.2.1:1234/renew",
		"https://localhost:1234/renew",
		"https://127.0.0.1:1234/other",
		"https://127.0.0.1:1234/renew?token=x",
	} {
		if err := validateLoopbackURL(raw); err == nil {
			t.Fatalf("invalid CA URL accepted: %s", raw)
		}
	}
}
