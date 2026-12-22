// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package tls

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"slices"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

// IANA TLS SignatureScheme assignments, draft-reddy-tls-slhdsa-02.
// These identify Pure SLH-DSA only. Never infer them from an OID suffix.
var slhSchemes = [...]struct {
	scheme SignatureScheme
	set    slhdsa.ParameterSet
}{
	{0x0911, slhdsa.SHA2_128s},
	{0x0912, slhdsa.SHA2_128f},
	{0x0913, slhdsa.SHA2_192s},
	{0x0914, slhdsa.SHA2_192f},
	{0x0915, slhdsa.SHA2_256s},
	{0x0916, slhdsa.SHA2_256f},
	{0x0917, slhdsa.SHAKE_128s},
	{0x0918, slhdsa.SHAKE_128f},
	{0x0919, slhdsa.SHAKE_192s},
	{0x091a, slhdsa.SHAKE_192f},
	{0x091b, slhdsa.SHAKE_256s},
	{0x091c, slhdsa.SHAKE_256f},
}

func slhScheme(profile slhdsa.Profile) (SignatureScheme, bool) {
	if profile.Mode() == slhdsa.Pure {
		for _, entry := range slhSchemes {
			if profile.ParameterSet() == entry.set {
				return entry.scheme, true
			}
		}
	}
	return 0, false
}

func slhProfile(scheme SignatureScheme) (slhdsa.Profile, bool) {
	for _, entry := range slhSchemes {
		if scheme == entry.scheme {
			p, err := slhdsa.ProfileFor(entry.set, slhdsa.Pure)
			return p, err == nil
		}
	}
	return slhdsa.Profile{}, false
}

// SignatureSchemeByName resolves an exact Bigfoot PQ profile or IANA
// conventional signature name. Availability also depends on local policy.
func SignatureSchemeByName(name string) (SignatureScheme, bool) {
	switch name {
	case "ML-DSA-44":
		return MLDSA44, true
	case "ML-DSA-65":
		return MLDSA65, true
	case "ML-DSA-87":
		return MLDSA87, true
	case "ed25519":
		return Ed25519, true
	case "ecdsa_secp256r1_sha256":
		return ECDSAWithP256AndSHA256, true
	case "ecdsa_secp384r1_sha384":
		return ECDSAWithP384AndSHA384, true
	case "ecdsa_secp521r1_sha512":
		return ECDSAWithP521AndSHA512, true
	case "rsa_pss_rsae_sha256":
		return PSSWithSHA256, true
	case "rsa_pss_rsae_sha384":
		return PSSWithSHA384, true
	case "rsa_pss_rsae_sha512":
		return PSSWithSHA512, true
	case "rsa_pkcs1_sha256":
		return PKCS1WithSHA256, true
	case "rsa_pkcs1_sha384":
		return PKCS1WithSHA384, true
	case "rsa_pkcs1_sha512":
		return PKCS1WithSHA512, true
	}
	for _, entry := range slhSchemes {
		if p, ok := slhProfile(entry.scheme); ok && p.String() == name {
			return entry.scheme, true
		}
	}
	return 0, false
}

func signatureOptions(scheme SignatureScheme, hash crypto.Hash) crypto.SignerOpts {
	if p, ok := slhProfile(scheme); ok {
		return slhdsa.SigningOptions{Profile: p}
	}
	return hash
}

// Filter a preference list without changing either input. An explicit
// empty allowlist must never restore the defaults.
func restrict[T comparable](values, allowed []T) []T {
	if allowed == nil {
		return values
	}
	return slices.DeleteFunc(slices.Clone(values), func(v T) bool {
		return !slices.Contains(allowed, v)
	})
}

func (c *Config) clientSchemes() ([]SignatureScheme, []SignatureScheme) {
	cv := restrict(supportedSignatureAlgorithms(VersionTLS13, VersionTLS13), c.ClientSignatureAlgorithms)
	cert := restrict(supportedSignatureAlgorithmsCert(VersionTLS13, VersionTLS13), c.ClientCertificateSignatureAlgorithms)
	return cv, cert
}

func (c *Config) allowedClientChains(chains [][]*x509.Certificate) ([][]*x509.Certificate, error) {
	if c.ClientCertificateSignatureAlgorithms == nil {
		return chains, nil
	}
	_, allowed := c.clientSchemes()
	var accepted [][]*x509.Certificate
	for _, chain := range chains {
		valid := len(chain) != 0
		// The last certificate is the configured trust anchor.
		for i := 0; i+1 < len(chain); i++ {
			scheme, err := certificateSignatureScheme(chain[i], chain[i+1])
			if err != nil || !slices.Contains(allowed, scheme) {
				valid = false
				break
			}
		}
		if valid {
			accepted = append(accepted, chain)
		}
	}
	if len(accepted) == 0 {
		return nil, errors.New("tls: no client chain satisfies the certificate signature policy")
	}
	return accepted, nil
}

func hasSLHPath(chain []*x509.Certificate) bool {
	for _, cert := range chain {
		if cert == nil || cert.PublicKeyAlgorithm == x509.UnknownPublicKeyAlgorithm ||
			cert.SignatureAlgorithm == x509.UnknownSignatureAlgorithm {
			return true
		}
	}
	return false
}

func (c *Config) hasSignaturePolicy() bool {
	return c.ServerSignatureAlgorithms != nil || c.ClientSignatureAlgorithms != nil ||
		c.ClientCertificateSignatureAlgorithms != nil
}

// TLS 1.3 PSKs skip both CertificateVerify messages. When ticket keys are
// shared by cloned or reconfigured servers, require an exact match of the
// effective signature policy bound into the authenticated ticket.
func (c *Config) signaturePolicyBinding() []byte {
	if !c.hasSignaturePolicy() {
		return nil
	}
	server := restrict(supportedSignatureAlgorithms(VersionTLS13, VersionTLS13), c.ServerSignatureAlgorithms)
	client, cert := c.clientSchemes()
	binding := []byte("bigfoot/tls/signatures/v1\x00")
	for _, list := range [][]SignatureScheme{server, client, cert} {
		binding = binary.BigEndian.AppendUint16(binding, uint16(len(list)))
		for _, id := range list {
			binding = binary.BigEndian.AppendUint16(binding, uint16(id))
		}
	}
	return binding
}

// Use the same suite predicate as a pre-TLS 1.3 handshake. A disabled
// ECDHE group must not make an otherwise compatible signing key usable.
func (c *Config) validateLegacyIdentity(version uint16, identity *Certificate) error {
	signer, ok := identity.PrivateKey.(crypto.Signer)
	if !ok || !authPolicyAllowsPublicKey(signer.Public()) {
		return errors.New("tls: no permitted legacy server key")
	}
	hs := serverHandshakeState{
		c:       &Conn{vers: version},
		ecdheOk: len(c.curvePreferences(version)) > 0,
	}
	switch signer.Public().(type) {
	case *ecdsa.PublicKey:
		hs.ecSignOk = true
	case ed25519.PublicKey:
		hs.ecSignOk = version == VersionTLS12
	case *rsa.PublicKey:
		hs.rsaSignOk = true
		_, hs.rsaDecryptOk = identity.PrivateKey.(crypto.Decrypter)
	default:
		return errors.New("tls: unsupported legacy server key")
	}
	if version == VersionTLS12 {
		if _, err := selectSignatureScheme(version, identity, supportedSignatureAlgorithms(version, version)); err != nil {
			return err
		}
	}
	suites := c.cipherSuites(true)
	if selectCipherSuite(suites, suites, hs.cipherSuiteOk) == nil {
		return errors.New("tls: no usable legacy cipher suite for this identity and group policy")
	}
	return nil
}

// ValidateServerPolicy checks the effective intersection with the runtime's
// TLS policy and the currently configured signing key before binding a socket.
// It does not authenticate the identity or perform a handshake.
func (c *Config) ValidateServerPolicy(identity *Certificate) error {
	if c == nil || identity == nil || len(identity.Certificate) == 0 {
		return errors.New("tls: missing server identity")
	}
	if c.MinVersion < VersionTLS13 && c.hasSignaturePolicy() {
		return errors.New("tls: signature allowlists require TLS 1.3")
	}
	version := c.maxSupportedVersion(roleServer, false)
	if version == 0 {
		return errors.New("tls: no permitted server protocol version")
	}
	if version < VersionTLS13 {
		if c.CipherSuitesTLS13 != nil {
			return errors.New("tls: TLS 1.3 suites configured with an earlier maximum version")
		}
		return c.validateLegacyIdentity(version, identity)
	}
	if len(c.curvePreferences(VersionTLS13)) == 0 || len(c.serverSuitesTLS13(true)) == 0 {
		return errors.New("tls: no permitted group or TLS 1.3 cipher suite")
	}
	cv, cert := c.clientSchemes()
	if c.ClientAuth != NoClientCert && (len(cv) == 0 || len(cert) == 0) {
		return errors.New("tls: no permitted client authentication schemes")
	}
	offers := restrict(supportedSignatureAlgorithms(VersionTLS13, VersionTLS13), c.ServerSignatureAlgorithms)
	if len(offers) == 0 {
		return errors.New("tls: no permitted server signature schemes")
	}
	_, err := selectSignatureScheme(VersionTLS13, identity, offers)
	return err
}
