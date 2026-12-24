// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package capability

import "github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"

// Feature describes a product path separately from the algorithm/provider
// entries. It is static build metadata, not a probe of a configured CA or HSM.
// Unknown fields are additive to the version 1 JSON document.
type Feature struct {
	Role           string   `json:"role,omitempty"`
	Recognized     bool     `json:"recognized,omitempty"`
	Activation     string   `json:"activation,omitempty"`
	Name           string   `json:"name"`
	Algorithm      string   `json:"algorithm"`
	Provider       string   `json:"provider"`
	Implementation string   `json:"implementation"`
	Build          string   `json:"build"`
	Availability   string   `json:"availability"`
	Maturity       string   `json:"maturity"`
	Qualification  string   `json:"qualification"`
	QualifiedWith  []string `json:"qualifiedWith,omitempty"`
	Conditions     string   `json:"conditions,omitempty"`
	Reason         string   `json:"reason,omitempty"`
}

func currentFeatures() []Feature {
	features := []Feature{
		{
			Name: "x509.classic", Algorithm: "ECDSA-P256", Provider: "softkms",
			Implementation: "implemented", Build: "compiled", Availability: "conditional",
			Maturity: "stable", Qualification: "not_verified",
			Conditions: "configured classical CA and authorized provisioner",
		},
		{
			Name: "mlkem.key.generate", Algorithm: "ML-KEM-512/768/1024", Provider: "softkms",
			Implementation: "implemented", Build: "compiled", Availability: "conditional",
			Maturity: "stable", Qualification: "not_verified",
			Conditions: "selected ML-KEM profile and local key storage",
		},
		{
			Name: "acme.issue", Algorithm: "ML-DSA-44/65/87", Provider: "softkms",
			Implementation: "implemented", Build: compiledMLDSA(), Availability: conditionalMLDSA(),
			Maturity: "stable", Qualification: "not_verified",
			Conditions: "matching CA profile, ACME provisioner and authorized challenge",
		},
		{
			Name: "acme.issue", Algorithm: "SLH-DSA", Provider: "softkms",
			Implementation: "implemented", Build: "compiled", Availability: "conditional",
			Maturity: "stable", Qualification: "not_verified",
			Conditions: "matching SLH-DSA CA profile and ACME provisioner",
		},
		{
			Name: "acme.issue", Algorithm: "composite", Provider: "softkms",
			Implementation: "implemented", Build: compiledMLDSA(), Availability: conditionalMLDSA(),
			Maturity: "experimental", Qualification: "not_verified",
			Conditions: "authorized subject profile, active issuer and valid ACME challenge",
		},
		{
			Name: "x509.issue", Algorithm: "ECDSA-P256", Provider: "pkcs11",
			Implementation: "implemented", Build: compiledPKCS11(), Availability: conditionalPKCS11(),
			Maturity: "stable", Qualification: "not_verified",
			Conditions: "pinned root and intermediate token URIs and supported mechanism",
		},
		{
			Name: "x509.issue", Algorithm: "ML-DSA", Provider: "pkcs11",
			Implementation: "implemented", Build: compiledPKCS11(), Availability: conditionalPKCS11(),
			Maturity: "experimental", Qualification: "not_verified",
			Conditions: "Cryptoki 3.2 compatible token and supported ML-DSA mechanism",
		},
		{
			Name: "jose.sign", Algorithm: "ML-DSA", Provider: "softkms",
			Implementation: "implemented", Build: compiledMLDSA(), Availability: conditionalMLDSA(),
			Maturity: "stable", Qualification: "not_verified",
			Conditions: "supported ML-DSA parameter set and local key",
		},
		{
			Name: "ssh.revoke", Algorithm: "composite", Provider: "softkms",
			Implementation: "implemented", Build: compiledMLDSA(), Availability: conditionalMLDSA(),
			Maturity: "experimental", Qualification: "not_verified",
			Conditions: "authorized SSHPOP or JWK provisioner and composite subject key",
		},
		{
			Name: "mtc.standalone", Algorithm: "ML-DSA-44", Provider: "softkms",
			Implementation: "implemented", Build: compiledMLDSA(), Availability: conditionalMLDSA(),
			Maturity: "experimental", Qualification: "not_verified",
			Conditions: "configured MTC issuer and pinned trust policy",
		},
		{
			Name: "mtc.landmark-relative", Algorithm: "ML-DSA-44", Provider: "softkms",
			Implementation: "implemented", Build: compiledMLDSA(), Availability: conditionalMLDSA(),
			Maturity: "experimental", Qualification: "not_verified",
			Conditions: "active landmark, log and pinned trust policy",
		},
		{
			Name: "mtc.cosign", Algorithm: "ML-DSA-44", Provider: "softkms",
			Implementation: "implemented", Build: compiledMLDSA(), Availability: conditionalMLDSA(),
			Maturity: "experimental", Qualification: "not_verified",
			Conditions: "configured CA and mirror cosigners",
		},
		{
			Name: "mtc.validate", Algorithm: "ML-DSA-44", Provider: "softkms",
			Implementation: "implemented", Build: compiledMLDSA(), Availability: conditionalMLDSA(),
			Maturity: "experimental", Qualification: "not_verified",
			Conditions: "pinned trust policy and any required current CRL",
		},
		{
			Name: "ldp.distribute", Algorithm: "ML-DSA-44", Provider: "softkms",
			Implementation: "implemented", Build: compiledMLDSA(), Availability: conditionalMLDSA(),
			Maturity: "experimental", Qualification: "not_verified",
			Conditions: "configured distribution endpoint and authenticated policy",
		},
		{
			Name:           "tls.identity",
			Algorithm:      "SLH-DSA",
			Provider:       "softkms",
			Implementation: "implemented",
			Build:          "compiled",
			Availability:   "conditional",
			Maturity:       "experimental",
			Qualification:  NotVerified,
			Conditions:     "CA-managed TLS 1.3 listeners with pure SLH-DSA keys, compatible peers and trusted chains",
		},
		{
			Name: "tls.mtls", Algorithm: "X.509", Provider: "local",
			Implementation: "implemented", Build: "compiled", Availability: "conditional",
			Maturity: "stable", Qualification: "not_verified",
			Conditions: "verified client certificate chain and registered certificate",
		},
	}
	for _, group := range []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"} {
		features = append(features, Feature{
			Name:           "tls.hybrid",
			Algorithm:      group,
			Provider:       "local",
			Role:           "key_exchange",
			Recognized:     true,
			Implementation: "implemented",
			Build:          "compiled",
			Availability:   "conditional",
			Activation:     "unknown",
			Maturity:       "stable",
			Qualification:  NotVerified,
			Conditions:     "TLS 1.3 peers with compatible groups and active security policy",
		})
	}
	for _, profile := range slhdsa.Profiles() {
		features = append(features, Feature{
			Name: "slh.sign", Algorithm: profile.String(), Provider: "softkms",
			Implementation: "implemented", Build: "compiled", Availability: "conditional",
			Maturity: "stable", Qualification: "not_verified",
			Conditions: "local key with matching SLH-DSA profile",
		})
	}
	return features
}

func compiledMLDSA() string {
	if mldsaCompiled {
		return "compiled"
	}
	return "disabled"
}

func conditionalMLDSA() string {
	if mldsaCompiled {
		return "conditional"
	}
	return "unavailable"
}

func compiledPKCS11() string {
	if pkcs11Compiled {
		return "compiled"
	}
	return "disabled"
}

func conditionalPKCS11() string {
	if pkcs11Compiled {
		return "conditional"
	}
	return "unavailable"
}
