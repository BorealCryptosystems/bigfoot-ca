// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package capability

import "github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"

// listenerFeatures reports configuration choices. Default selection and the
// peer's offer are only known when the CA configures a listener and negotiates.
func listenerFeatures() []Feature {
	var features []Feature
	add := func(name, role, algorithm, condition, maturity string) {
		features = append(features, Feature{
			Name:           name,
			Algorithm:      algorithm,
			Provider:       "local",
			Role:           role,
			Implementation: "implemented",
			Build:          "compiled",
			Availability:   "conditional",
			Maturity:       maturity,
			Qualification:  NotVerified,
			Conditions:     condition,
		})
	}
	const groupCondition = "compatible peer and listener version, group and security policy"
	for _, group := range []string{"CurveP256", "CurveP384", "CurveP521", "X25519"} {
		add("tls.group", "key_exchange", group, groupCondition, "stable")
	}
	add("tls.group", "key_exchange", "MLKEM1024", "TLS 1.3, "+groupCondition, "stable")
	for _, group := range []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"} {
		add("tls.hybrid", "key_exchange", group, "TLS 1.3, "+groupCondition, "stable")
	}
	for _, suite := range []string{"TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"} {
		add("tls.cipherSuite13", "cipher_suite", suite, "TLS 1.3, compatible peer and listener cipher policy", "stable")
	}
	signature := func(name, maturity string) {
		add("tls.handshakeSignature", "certificate_verify", name, "compatible signing identity, peer and listener signature policy", maturity)
		add("tls.certificateSignature", "client_chain", name, "client authentication enabled, compatible peer and trusted certificate chain", maturity)
	}
	for _, name := range []string{
		"ed25519", "ecdsa_secp256r1_sha256", "ecdsa_secp384r1_sha384", "ecdsa_secp521r1_sha512",
		"rsa_pss_rsae_sha256", "rsa_pss_rsae_sha384", "rsa_pss_rsae_sha512",
	} {
		signature(name, "stable")
	}
	for _, name := range mldsaAlgorithms {
		signature(name, "stable")
	}
	for _, profile := range slhdsa.Profiles() {
		if profile.Mode() == slhdsa.Pure {
			signature(profile.String(), "experimental")
		}
	}
	for _, name := range []string{"rsa_pkcs1_sha256", "rsa_pkcs1_sha384", "rsa_pkcs1_sha512"} {
		add("tls.certificateSignature", "client_chain", name, "client authentication enabled, compatible peer and trusted certificate chain", "stable")
	}
	return features
}
