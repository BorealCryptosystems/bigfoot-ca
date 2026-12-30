// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package provisioner

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/keyutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"
)

// SignatureProfiles reports the candidate names, independent of which
// profiles are compiled or authorized for this authority.
func SignatureProfiles() []string {
	names := []string{"RSA", "ECDSA", "Ed25519", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}
	for _, p := range slhdsa.Profiles() {
		names = append(names, p.String())
	}
	for _, p := range composite.Profiles() {
		if name, err := p.Name(); err == nil {
			names = append(names, name)
		}
	}
	return names
}

// UnmarshalJSON rejects duplicate, noncanonical and null fields before the
// decoder can silently turn a restriction into an inherited default.
func (p *SignaturePolicy) UnmarshalJSON(data []byte) error {
	d := json.NewDecoder(bytes.NewReader(data))
	start, err := d.Token()
	if err != nil || start != json.Delim('{') {
		return errors.New("expected signature policy object")
	}
	result := *p
	fields := map[string]any{
		"allowedProfiles":          &result.AllowedProfiles,
		"allowedOperations":        &result.AllowedOperations,
		"allowedKeyUsages":         &result.AllowedKeyUsages,
		"allowedExtendedKeyUsages": &result.AllowedExtendedKeyUsages,
		"allowedRSABits":           &result.AllowedRSABits,
		"allowedECDSACurves":       &result.AllowedECDSACurves,
	}
	empty := true
	for d.More() {
		token, err := d.Token()
		key, ok := token.(string)
		target := fields[key]
		if err != nil || !ok || target == nil {
			return errors.New("unknown or duplicate signature restriction")
		}
		delete(fields, key)
		var value json.RawMessage
		if d.Decode(&value) != nil || len(value) == 0 || value[0] != '[' || json.Unmarshal(value, target) != nil {
			return errors.New("signature restriction requires a list")
		}
		empty = false
	}
	if _, err := d.Token(); err != nil || empty {
		return errors.New("empty or malformed signature policy")
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("trailing signature policy data")
	}
	*p = result
	return nil
}

func uniqueRestriction[T comparable](list []T, allowed func(T) bool) bool {
	if list == nil {
		return true
	}
	if len(list) == 0 {
		return false
	}
	seen := make(map[T]bool, len(list))
	for _, v := range list {
		if seen[v] || !allowed(v) {
			return false
		}
		seen[v] = true
	}
	return true
}

func (p *SignaturePolicy) validateRestrictions() error {
	if !uniqueRestriction(p.AllowedOperations, func(v string) bool { return slices.Contains([]string{"issue", "renew", "rekey", "revoke"}, v) }) {
		return errors.New("empty, duplicate or unsupported X.509 operation")
	}
	if p.AllowedRSABits != nil && !slices.Contains(p.AllowedProfiles, "RSA") ||
		!uniqueRestriction(p.AllowedRSABits, func(n uint32) bool { return n >= uint32(keyutil.MinRSAKeyBytes*8) && n%8 == 0 }) {
		return errors.New("invalid RSA subject size restriction")
	}
	if p.AllowedECDSACurves != nil && !slices.Contains(p.AllowedProfiles, "ECDSA") ||
		!uniqueRestriction(p.AllowedECDSACurves, func(v string) bool { return slices.Contains([]string{"P-256", "P-384", "P-521"}, v) }) {
		return errors.New("invalid ECDSA subject curve restriction")
	}
	_, _, err := p.usages()
	return err
}

// Reuse the template vocabulary. Reject aliases resolving to the same bit
// or purpose, and reject wildcard and CA usages for restricted end entities.
func (p *SignaturePolicy) usages() (x509.KeyUsage, []x509.ExtKeyUsage, error) {
	var ku x509.KeyUsage
	var eku []x509.ExtKeyUsage
	if !uniqueRestriction(p.AllowedKeyUsages, func(v string) bool {
		data, err := json.Marshal(v)
		var bit x509util.KeyUsage
		if err != nil || json.Unmarshal(data, &bit) != nil || x509.KeyUsage(bit)&(ku|x509.KeyUsageCertSign|x509.KeyUsageCRLSign) != 0 {
			return false
		}
		ku |= x509.KeyUsage(bit)
		return true
	}) {
		return 0, nil, errors.New("invalid end entity key usage restriction")
	}
	if !uniqueRestriction(p.AllowedExtendedKeyUsages, func(v string) bool {
		data, err := json.Marshal(v)
		var u x509util.ExtKeyUsage
		if err != nil || json.Unmarshal(data, &u) != nil || len(u) != 1 || u[0] == x509.ExtKeyUsageAny || slices.Contains(eku, u[0]) {
			return false
		}
		eku = append(eku, u[0])
		return true
	}) {
		return 0, nil, errors.New("invalid extended key usage restriction")
	}
	return ku, eku, nil
}

// CheckKeyParameters applies the parameter restrictions to an already validated
// subject algorithm. It does not validate a public key or authorize issuance.
// Both candidate previews and final templates use this same predicate.
func (p *SignaturePolicy) CheckKeyParameters(algorithm string, bits uint32, curve string) error {
	if p == nil {
		return nil
	}
	switch algorithm {
	case "RSA":
		if p.AllowedRSABits != nil && !slices.Contains(p.AllowedRSABits, bits) {
			return errors.New("RSA size denied")
		}
	case "ECDSA":
		if p.AllowedECDSACurves != nil && !slices.Contains(p.AllowedECDSACurves, curve) {
			return errors.New("ECDSA curve denied")
		}
	}
	return nil
}

// CheckTemplate runs after the last modifier. Raw overrides must match the
// typed values, including preserved extensions in a renewal template.
func (p *SignaturePolicy) CheckTemplate(cert *x509.Certificate) error {
	if p == nil {
		return nil
	}
	if cert == nil || cert.IsCA {
		return errors.New("invalid end entity template")
	}
	switch key := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		if key == nil || key.N == nil {
			return errors.New("RSA size denied")
		}
		if err := p.CheckKeyParameters("RSA", uint32(key.N.BitLen()), ""); err != nil {
			return err
		}
	case *ecdsa.PublicKey:
		if key == nil || key.Curve == nil {
			return errors.New("ECDSA curve denied")
		}
		if err := p.CheckKeyParameters("ECDSA", 0, key.Curve.Params().Name); err != nil {
			return err
		}
	}
	ku, eku, err := p.usages()
	if err != nil {
		return err
	}
	if ku != 0 && (cert.KeyUsage == 0 || cert.KeyUsage&^ku != 0) {
		return errors.New("key usage denied")
	}
	if eku != nil {
		if len(cert.ExtKeyUsage) == 0 || len(cert.UnknownExtKeyUsage) != 0 {
			return errors.New("missing or unknown extended key usage")
		}
		for _, u := range cert.ExtKeyUsage {
			if !slices.Contains(eku, u) {
				return errors.New("extended key usage denied")
			}
		}
	}
	var seenKU, seenEKU bool
	for _, ext := range cert.ExtraExtensions {
		switch {
		case ku != 0 && ext.Id.Equal([]int{2, 5, 29, 15}):
			expected, err := x509util.KeyUsage(cert.KeyUsage).Extension()
			if err != nil || seenKU || !bytes.Equal(expected.Value, ext.Value) {
				return errors.New("key usage override denied")
			}
			seenKU = true
		case eku != nil && ext.Id.Equal([]int{2, 5, 29, 37}):
			expected, err := x509util.ExtKeyUsage(cert.ExtKeyUsage).Extension(nil)
			if err != nil || seenEKU || !bytes.Equal(expected.Value, ext.Value) {
				return errors.New("extended key usage override denied")
			}
			seenEKU = true
		}
	}
	return nil
}

// Explicit stored identities share the issuer registry's 256-byte identifier
// bound. Omitting id retains each adapter's existing derived identity.
const maxExplicitProvisionerIDBytes = 256

func validateProfileFields(data []byte, typ string) error {
	d := json.NewDecoder(bytes.NewReader(data))
	if _, err := d.Token(); err != nil {
		return err
	}
	seen := make(map[string]bool)
	for d.More() {
		name, err := d.Token()
		field, ok := name.(string)
		if err != nil || !ok {
			return errors.New("invalid provisioner field")
		}
		var value json.RawMessage
		if err := d.Decode(&value); err != nil {
			return err
		}
		for _, key := range []string{"id", "signaturePolicy", "kemPolicy", "kemEnrollment", "type", "challenges", "replacementIdentifierPolicy"} {
			if !strings.EqualFold(field, key) {
				continue
			}
			if key == "challenges" && typ != "acme" {
				continue
			}
			if seen[key] || key != field || string(value) == "null" {
				return errors.New("duplicate, null or noncanonical provisioner field")
			}
			seen[key] = true
			if key == "id" {
				var id string
				if !utf8.Valid(value) || json.Unmarshal(value, &id) != nil || id == "" ||
					len(id) > maxExplicitProvisionerIDBytes || strings.TrimSpace(id) != id ||
					strings.IndexFunc(id, unicode.IsControl) >= 0 {
					return errors.New("invalid explicit provisioner id")
				}
				continue
			}
			if key == "replacementIdentifierPolicy" {
				var mode string
				if json.Unmarshal(value, &mode) != nil || (mode != "exact" && mode != "overlap") {
					return errors.New("replacementIdentifierPolicy must be exact or overlap")
				}
			}
			if key == "signaturePolicy" && slices.Contains([]string{"jwk", "x5c", "oidc", "azure", "gcp", "aws", "k8ssa", "nebula", "scep"}, typ) {
				continue
			}
			if key != "type" && typ != "acme" {
				return errors.New("unsupported provisioner policy")
			}
		}
	}
	return nil
}
