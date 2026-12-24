package softcas

import (
	"bytes"
	"crypto/x509"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/compositekem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

// Keep the expected order independent of the implementation registries.
// Entries correspond consecutively to id-alg 37 through 66.
var expectedCompositeAlgorithms = []string{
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
	"id-MLKEM768-RSA2048-SHA3-256",
	"id-MLKEM768-RSA3072-SHA3-256",
	"id-MLKEM768-RSA4096-SHA3-256",
	"id-MLKEM768-X25519-SHA3-256",
	"id-MLKEM768-ECDH-P256-SHA3-256",
	"id-MLKEM768-ECDH-P384-SHA3-256",
	"id-MLKEM768-ECDH-brainpoolP256r1-SHA3-256",
	"id-MLKEM1024-RSA3072-SHA3-256",
	"id-MLKEM1024-ECDH-P384-SHA3-256",
	"id-MLKEM1024-ECDH-brainpoolP384r1-SHA3-256",
	"id-MLKEM1024-X448-SHA3-256",
	"id-MLKEM1024-ECDH-P521-SHA3-256",
}

type issuerInventory struct {
	native  []string
	singles []string
	pairs   []string
	kems    []mlkem.Profile
}

func softwareIssuers(t *testing.T) issuerInventory {
	t.Helper()
	native := []string{"RSA-3072", "ECDSA-P256", "Ed25519", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}
	inv := issuerInventory{native: native, singles: slices.Clone(native), kems: []mlkem.Profile{mlkem.MLKEM512, mlkem.MLKEM768, mlkem.MLKEM1024}}
	seen := make(map[string]bool)
	for _, p := range slhdsa.Profiles() {
		seen[p.String()] = true
	}
	if len(seen) != 24 || len(slhdsa.Profiles()) != 24 || len(composite.Profiles()) != 18 || len(compositekem.Profiles()) != 12 {
		t.Fatal("unexpected signature or KEM registry size")
	}
	for _, prefix := range []string{"SLH-DSA-", "HashSLH-DSA-"} {
		for _, hash := range []string{"SHA2-", "SHAKE-"} {
			for _, params := range []string{"128s", "128f", "192s", "192f", "256s", "256f"} {
				profile := prefix + hash + params
				if !seen[profile] {
					t.Fatalf("missing %s", profile)
				}
				inv.singles = append(inv.singles, profile)
			}
		}
	}
	for i, name := range expectedCompositeAlgorithms {
		want := fmt.Sprintf("1.3.6.1.5.5.7.6.%d", 37+i)
		var compiled bool
		if i < 18 {
			p, err := composite.ProfileFromName(name)
			requireMixed(t, err)
			oid, err := p.OID()
			requireMixed(t, err)
			if oid.String() != want || !slices.Contains(composite.Profiles(), p) {
				t.Fatalf("signature registry mismatch for %s", name)
			}
			compiled = p.Available()
			if compiled {
				inv.pairs = append(inv.pairs, name)
			}
		} else {
			p := compositekem.Profile(name)
			oid, err := p.OID()
			requireMixed(t, err)
			if oid.String() != want || !slices.Contains(compositekem.Profiles(), p) {
				t.Fatalf("KEM registry mismatch for %s", name)
			}
			compiled = p.Available()
			if compiled {
				inv.kems = append(inv.kems, mlkem.Profile(name))
			}
		}
		if !compiled {
			if !strings.Contains(name, "brainpool") || os.Getenv("BIGFOOT_REQUIRE_OPENSSL") == "1" {
				t.Fatalf("required software profile unavailable: %s", name)
			}
			t.Logf("portable build: %s unavailable", name)
		}
	}
	return inv
}

func TestSoftwareIssuerInventory(t *testing.T) {
	inv := softwareIssuers(t)
	issuers := len(inv.singles) + len(inv.pairs)
	t.Logf("%d issuers, %d subjects, %d KEM certificates", issuers, issuers+len(inv.kems), issuers*len(inv.kems))
	if os.Getenv("BIGFOOT_REQUIRE_OPENSSL") == "1" && (issuers != 48 || len(inv.kems) != 15) {
		t.Fatal("incomplete OpenSSL inventory")
	}
}

// Cover the two squares not exercised by the mixed-signature rectangle.
// Each subtest owns its issuer. Requests are immutable after construction.
func TestSoftCASSignatureSquares(t *testing.T) {
	inv := softwareIssuers(t)
	for _, names := range [][]string{inv.singles, inv.pairs} {
		requests := make(map[string]apiv1.X509Request, len(names))
		for _, name := range names {
			requests[name] = mixedTestSubject(t, name)
		}
		for _, issuer := range names {
			t.Run(issuer, func(t *testing.T) {
				t.Parallel()
				svc, anchor := mixedTestIssuer(t, issuer)
				svc.SLHDERLimits = mixedTestLimits
				for i, subject := range names {
					t.Run(subject, func(t *testing.T) {
						req := requests[subject]
						projection, err := req.SignatureProjection()
						requireMixed(t, err)
						template := mixedTemplate(int64(i+2), false)
						var der []byte
						switch {
						case slices.Contains(inv.pairs, issuer):
							out, err := svc.CreateCompositeCertificate(&apiv1.CreateCompositeCertificateRequest{
								Template: template, CSR: req, Lifetime: time.Hour, Limits: mixedTestLimits,
							})
							requireMixed(t, err)
							der = out.Certificate.RawDER()
						case !slices.Contains(inv.native, issuer) || !slices.Contains(inv.native, subject):
							out, err := svc.CreateSLHCertificate(&apiv1.CreateSLHCertificateRequest{
								Template: template, CSR: req, Lifetime: time.Hour,
							})
							requireMixed(t, err)
							der = out.Certificate.RawDER()
						default:
							template.PublicKey = projection.PublicKey
							out, err := svc.CreateCertificate(&apiv1.CreateCertificateRequest{
								Template: template, Lifetime: time.Hour,
							})
							requireMixed(t, err)
							der = out.Certificate.Raw
						}
						leaf, err := x509.ParseCertificate(der)
						requireMixed(t, err)
						if !bytes.Equal(leaf.RawSubjectPublicKeyInfo, projection.RawSubjectPublicKeyInfo) || leaf.IsCA || leaf.SerialNumber.Cmp(template.SerialNumber) != 0 || leaf.KeyUsage != x509.KeyUsageDigitalSignature {
							t.Fatal("unexpected signature leaf binding")
						}
						requireMixed(t, composite.CheckMixedIssuer(der, anchor, mixedTestLimits))
						altered := bytes.Clone(der)
						altered[len(altered)-1] ^= 1
						if composite.CheckMixedIssuer(altered, anchor, mixedTestLimits) == nil {
							t.Fatal("modified certificate accepted")
						}
					})
				}
			})
		}
	}
}
