//go:build cgo && softhsm2

package pkcs11

import (
	"os"
	"strings"
	"sync"

	"github.com/ThalesGroup/crypto11"
)

var softHSM2Once sync.Once

// mustPKCS11 uses a caller-provided SoftHSM module and an isolated test token.
// The runner owns token initialization and removal; no token or PIN is assumed.
func mustPKCS11(t TBTesting) *PKCS11 {
	t.Helper()
	testModule = "SoftHSM2"
	path := os.Getenv("BIGFOOT_PKCS11_TEST_MODULE")
	label := os.Getenv("BIGFOOT_PKCS11_TEST_TOKEN")
	pin := os.Getenv("BIGFOOT_PKCS11_TEST_PIN")
	if path == "" || label == "" || pin == "" {
		t.Fatalf("SoftHSM2 tests require BIGFOOT_PKCS11_TEST_MODULE, BIGFOOT_PKCS11_TEST_TOKEN and BIGFOOT_PKCS11_TEST_PIN")
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		t.Fatalf("SoftHSM2 test module is not a regular file")
	}
	p11, err := crypto11.Configure(&crypto11.Config{
		Path:       path,
		TokenLabel: label,
		Pin:        pin,
	})
	if err != nil {
		t.Fatalf("failed to configure SoftHSM2: %s", strings.ReplaceAll(err.Error(), pin, "[REDACTED]"))
	}

	k := &PKCS11{
		p11: p11,
	}

	// A fresh token is prepared by the runner, so no prior objects are removed.
	softHSM2Once.Do(func() {
		setup(t, k)
	})

	return k
}
