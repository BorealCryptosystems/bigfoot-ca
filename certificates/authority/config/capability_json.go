package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
)

// checkProfileJSON rejects ambiguous or non-text profile declarations before
// the standard decoder can collapse them into a classical zero value.
func checkProfileJSON(input io.Reader) error {
	decoder := json.NewDecoder(input)
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	if token != json.Delim('{') {
		return nil
	}
	authoritySeen := false
	mtcSeen := false
	for decoder.More() {
		name, err := decoder.Token()
		if err != nil {
			return err
		}
		field, ok := name.(string)
		if !ok {
			return fmt.Errorf("invalid configuration key")
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return err
		}
		if strings.EqualFold(field, "mtc") {
			if mtcSeen {
				return fmt.Errorf("duplicate MTC configuration")
			}
			mtcSeen = true
			if err := checkMTCJSON(value); err != nil {
				return err
			}
			continue
		}
		if !strings.EqualFold(field, "authority") {
			continue
		}
		if authoritySeen {
			return &capability.Error{Code: capability.InvalidProfileCode,
				Reason: "duplicate authority configuration"}
		}
		authoritySeen = true
		if err := checkAuthorityProfileJSON(value); err != nil {
			return err
		}
	}
	if _, err := decoder.Token(); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		if err != nil {
			return err
		}
		return &capability.Error{Code: capability.InvalidProfileCode,
			Reason: "extra JSON after authority configuration"}
	}
	return nil
}

func checkMTCJSON(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return fmt.Errorf("MTC configuration must be an object")
	}
	seen := make(map[string]bool)
	for decoder.More() {
		name, err := decoder.Token()
		if err != nil {
			return err
		}
		field, ok := name.(string)
		if !ok || seen[strings.ToLower(field)] {
			return fmt.Errorf("duplicate or invalid MTC configuration key")
		}
		seen[strings.ToLower(field)] = true
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return err
		}
	}
	if _, err := decoder.Token(); err != nil {
		return err
	}
	strict := json.NewDecoder(bytes.NewReader(data))
	strict.DisallowUnknownFields()
	var result MTCConfig
	if err := strict.Decode(&result); err != nil {
		return err
	}
	if _, err := strict.Token(); err != io.EOF {
		return fmt.Errorf("extra JSON after MTC configuration")
	}
	return nil
}

func checkAuthorityProfileJSON(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	if token != json.Delim('{') {
		return nil
	}
	profileSeen := false
	for decoder.More() {
		name, err := decoder.Token()
		if err != nil {
			return err
		}
		field, ok := name.(string)
		if !ok {
			return fmt.Errorf("invalid authority configuration key")
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return err
		}
		if !strings.EqualFold(field, "x509Profile") {
			continue
		}
		if profileSeen {
			return &capability.Error{Code: capability.InvalidProfileCode,
				Reason: "duplicate X.509 profile"}
		}
		profileSeen = true
		var profile string
		if err := json.Unmarshal(value, &profile); err != nil || profile == "" {
			return &capability.Error{Code: capability.InvalidProfileCode,
				Reason: "X.509 profile must be a non-empty string"}
		}
	}
	if _, err := decoder.Token(); err != nil {
		return fmt.Errorf("invalid authority configuration: %w", err)
	}
	return nil
}
