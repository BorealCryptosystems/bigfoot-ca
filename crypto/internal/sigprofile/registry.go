// Package sigprofile shares RFC 10073 wire names between the software
// implementation and local capability reporting, without importing keys.
package sigprofile

import (
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/internal/brainpool"
)

const FirstArc = 37
const LastArc = 54

// Names returns a fresh list in increasing OID order.
func Names() [LastArc - FirstArc + 1]string {
	return [...]string{
		"id-MLDSA44-RSA2048-PSS-SHA256",
		"id-MLDSA44-RSA2048-PKCS15-SHA256",
		"id-MLDSA44-Ed25519-SHA512",
		"id-MLDSA44-ECDSA-P256-SHA256",
		"id-MLDSA65-RSA3072-PSS-SHA512",
		"id-MLDSA65-RSA3072-PKCS15-SHA512",
		"id-MLDSA65-RSA4096-PSS-SHA512",
		"id-MLDSA65-RSA4096-PKCS15-SHA512",
		"id-MLDSA65-ECDSA-P256-SHA512",
		"id-MLDSA65-ECDSA-P384-SHA512",
		"id-MLDSA65-ECDSA-brainpoolP256r1-SHA512",
		"id-MLDSA65-Ed25519-SHA512",
		"id-MLDSA87-ECDSA-P384-SHA512",
		"id-MLDSA87-ECDSA-brainpoolP384r1-SHA512",
		"id-MLDSA87-Ed448-SHAKE256",
		"id-MLDSA87-RSA3072-PSS-SHA512",
		"id-MLDSA87-RSA4096-PSS-SHA512",
		"id-MLDSA87-ECDSA-P521-SHA512",
	}
}

func Name(arc int) string {
	if arc < FirstArc || arc > LastArc {
		return ""
	}
	return Names()[arc-FirstArc]
}

func Arc(name string) int {
	for i, profile := range Names() {
		if profile == name {
			return FirstArc + i
		}
	}
	return 0
}

// Label is the literal ML-DSA context and composite label from section 6.
func Label(arc int) string {
	name := Name(arc)
	if name == "" {
		return ""
	}
	suffix := strings.TrimPrefix(name, "id-")
	suffix = strings.Replace(suffix, "brainpoolP256r1", "BP256", 1)
	suffix = strings.Replace(suffix, "brainpoolP384r1", "BP384", 1)
	return "COMPSIG-" + suffix
}

func NeedsOpenSSL(arc int) bool { return arc == 47 || arc == 50 }

func Compiled(arc int) bool {
	return Name(arc) != "" && (!NeedsOpenSSL(arc) || brainpool.Available())
}

// PKCS11 identifies provider paths with implemented pair binding.
func PKCS11(arc int) bool { return arc == 39 || arc == 45 || arc == 49 }
