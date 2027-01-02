// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
)

type issuerFields map[string]json.RawMessage

// Reject duplicate keys before the regular Go decoder can merge values.
// For an existing configuration, validate only its selection fields here.
// Objects introduced by the revision format use a closed vocabulary.
func issuerObject(data []byte, strict bool, fields ...string) (issuerFields, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	if v, err := decoder.Token(); err != nil || v != json.Delim('{') {
		return nil, ErrIssuerPlan
	}
	out := make(issuerFields)
	for decoder.More() {
		v, err := decoder.Token()
		name, ok := v.(string)
		if err != nil || !ok || out[name] != nil {
			return nil, ErrIssuerPlan
		}
		known := slices.Contains(fields, name)
		if !known {
			if strict {
				return nil, ErrIssuerPlan
			}
			for _, expected := range fields {
				if strings.EqualFold(name, expected) {
					return nil, ErrIssuerPlan
				}
			}
		}
		var raw json.RawMessage
		if decoder.Decode(&raw) != nil || known && bytes.Equal(raw, []byte("null")) {
			return nil, ErrIssuerPlan
		}
		out[name] = raw
	}
	if _, err := decoder.Token(); err != nil {
		return nil, ErrIssuerPlan
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, ErrIssuerPlan
	}
	return out, nil
}

var errListFull = fmt.Errorf("%w: too many entries", ErrIssuerPlan)
var errPrincipalLimit = fmt.Errorf("%w: %w", ErrIssuerPlan, registry.ErrPopulationLimit)

func issuerList[T any](raw []byte, limit int, decode func([]byte) (T, error)) ([]T, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	if v, err := d.Token(); err != nil || v != json.Delim('[') {
		return nil, ErrIssuerPlan
	}
	var out []T
	for d.More() {
		var item json.RawMessage
		if len(out) >= limit {
			return nil, errListFull
		}
		if d.Decode(&item) != nil {
			return nil, ErrIssuerPlan
		}
		value, err := decode(item)
		if err == errPrincipalLimit {
			return nil, err
		}
		if err != nil {
			return nil, ErrIssuerPlan
		}
		out = append(out, value)
	}
	if _, err := d.Token(); err != nil {
		return nil, ErrIssuerPlan
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, ErrIssuerPlan
	}
	return out, nil
}

func (f issuerFields) text(name string) string {
	var value string
	if json.Unmarshal(f[name], &value) != nil || !utf8.ValidString(value) || strings.ContainsRune(value, utf8.RuneError) {
		return ""
	}
	return value
}

func (f issuerFields) digest(name string) (registry.Digest, error) {
	var out registry.Digest
	text := f.text(name)
	if len(text) != 2*len(out) || text != strings.ToLower(text) {
		return out, ErrIssuerPlan
	}
	if _, err := hex.Decode(out[:], []byte(text)); err != nil || out == (registry.Digest{}) {
		return out, ErrIssuerPlan
	}
	return out, nil
}

func issuerUUID(raw []byte) (uuid.UUID, error) {
	var s string
	if json.Unmarshal(raw, &s) != nil || len(s) != 36 {
		return uuid.Nil, ErrIssuerPlan
	}
	id, err := uuid.Parse(s)
	if err != nil || id == uuid.Nil || id.String() != s {
		return uuid.Nil, ErrIssuerPlan
	}
	return id, nil
}

func issuerProfile(raw []byte) (decision.Algorithm, error) {
	var profile decision.Algorithm
	f, err := issuerObject(raw, true, "name", "curve", "bits")
	if err != nil {
		return profile, err
	}
	profile.Name = f.text("name")
	if bits := f["bits"]; bits != nil && (profile.Name != "RSA" || json.Unmarshal(bits, &profile.Bits) != nil) {
		return profile, ErrIssuerPlan
	}
	if f["curve"] != nil {
		if profile.Name != "ECDSA" {
			return profile, ErrIssuerPlan
		}
		profile.Curve = f.text("curve")
	}
	if !profile.ValidSigner() {
		return profile, ErrIssuerPlan
	}
	return profile, nil
}

func parentAge(raw []byte) (uint64, error) {
	if raw == nil {
		return 0, nil
	}
	f, err := issuerObject(raw, true, "mode", "maxAgeSeconds")
	if err != nil {
		return 0, err
	}
	if f.text("mode") == "recorded" && f["maxAgeSeconds"] == nil {
		return 0, nil
	}
	var seconds uint64
	if f.text("mode") != "fresh" || json.Unmarshal(f["maxAgeSeconds"], &seconds) != nil || seconds == 0 {
		return 0, ErrIssuerPlan
	}
	return seconds, nil
}

func continuitySource(raw []byte) (uuid.UUID, error) {
	if raw == nil {
		return uuid.Nil, nil
	}
	f, err := issuerObject(raw, true, "mode", "from")
	if err != nil {
		return uuid.Nil, err
	}
	if f.text("mode") == "distinct" && f["from"] == nil {
		return uuid.Nil, nil
	}
	if f.text("mode") != "continuity" {
		return uuid.Nil, ErrIssuerPlan
	}
	return issuerUUID(f["from"])
}

func issuerSpec(raw []byte) (registry.IssuerSpec, error) {
	var spec registry.IssuerSpec
	f, err := issuerObject(raw, true, "generation", "version", "chain", "keyRef", "crlScope", "profile", "state", "parentStatus", "dnPolicy")
	if err != nil {
		return spec, err
	}
	if spec.Path.Generation, err = issuerUUID(f["generation"]); err != nil {
		return spec, err
	}
	if spec.Path.Version, err = f.digest("version"); err != nil {
		return spec, err
	}
	if spec.Path.Chain, err = f.digest("chain"); err != nil {
		return spec, err
	}
	if spec.KeyRef, err = f.digest("keyRef"); err != nil {
		return spec, err
	}
	if f["crlScope"] != nil {
		if spec.CRLScope, err = f.digest("crlScope"); err != nil {
			return spec, err
		}
	}
	if spec.Profile, err = issuerProfile(f["profile"]); err != nil {
		return spec, err
	}
	if spec.MaxAgeSeconds, err = parentAge(f["parentStatus"]); err != nil {
		return spec, err
	}
	if spec.ContinuityFrom, err = continuitySource(f["dnPolicy"]); err != nil {
		return spec, err
	}
	switch f.text("state") {
	case "prepared":
		spec.State = decision.Prepared
	case "active":
		spec.State = decision.Active
	case "restricted":
		spec.State = decision.Restricted
	case "revocation-only":
		spec.State = decision.RevocationOnly
	case "retired":
		spec.State = decision.Retired
	default:
		return spec, ErrIssuerPlan
	}
	return spec, nil
}

func populationLimit(raw []byte) (int, error) {
	var limit int
	if json.Unmarshal(raw, &limit) != nil || limit < 1 || limit > 2147483647 {
		return 0, ErrIssuerPlan
	}
	return limit, nil
}

func issuerBinding(raw []byte, limit int) (registry.IssuerBinding, error) {
	var binding registry.IssuerBinding
	f, err := issuerObject(raw, true, "protocol", "provisioner", "fixed", "native", "population", "principals")
	if err != nil || (f["fixed"] == nil) == (f["native"] == nil) {
		return binding, ErrIssuerPlan
	}
	binding.Protocol = registry.Protocol(f.text("protocol"))
	binding.Provisioner = f.text("provisioner")
	if f["population"] != nil {
		binding.Population = f.text("population")
		if binding.Population == "" {
			return binding, ErrIssuerPlan
		}
	}
	if f["principals"] != nil {
		binding.Principals, err = issuerList(f["principals"], limit, func(raw []byte) (registry.Digest, error) {
			return (issuerFields{"principal": raw}).digest("principal")
		})
		if err == errListFull {
			return binding, errPrincipalLimit
		}
		if err != nil || len(binding.Principals) == 0 {
			return binding, ErrIssuerPlan
		}
	}
	if f["fixed"] != nil {
		binding.Fixed, err = issuerUUID(f["fixed"])
		return binding, err
	}
	selection, err := issuerObject(f["native"], true, "allowed", "default")
	if err != nil {
		return binding, err
	}
	binding.Allowed, err = issuerList(selection["allowed"], registry.MaxPlanIssuers, issuerUUID)
	if err != nil {
		return binding, err
	}
	binding.Default, err = issuerUUID(selection["default"])
	return binding, err
}
