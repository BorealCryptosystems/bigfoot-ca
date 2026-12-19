// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/uri"
)

const (
	tokenManifestHeader   = "BIGFOOT-PKCS11-COMPOSITE-V1\n"
	MaxTokenManifestBytes = 4096
)

// TokenKeyManifest carries public references to two nonexportable token
// objects. The KMS module configuration and PIN source live in ca.json.
type TokenKeyManifest struct {
	Profile     string `json:"profile"`
	MLDSA       string `json:"mlDsa"`
	Traditional string `json:"traditional"`
}

func validTokenObjectURI(value string) bool {
	parsed, err := uri.ParseWithScheme("pkcs11", value)
	return err == nil && parsed.RawQuery == "" && parsed.Fragment == "" &&
		parsed.Host == "" && parsed.Path == "" && len(parsed.Values) == 2 &&
		len(parsed.Values["id"]) == 1 && len(parsed.Values["object"]) == 1 &&
		len(parsed.GetEncoded("id")) > 0 && parsed.Get("object") != ""
}

func (manifest TokenKeyManifest) validate(profile Profile) error {
	name, err := profile.Name()
	if err != nil || manifest.Profile != name ||
		!validTokenObjectURI(manifest.MLDSA) ||
		!validTokenObjectURI(manifest.Traditional) ||
		manifest.MLDSA == manifest.Traditional {
		return errors.New("invalid PKCS #11 composite key references")
	}
	return nil
}

// MarshalTokenKeyManifest validates and encodes a versioned key reference.
func MarshalTokenKeyManifest(manifest TokenKeyManifest, profile Profile) ([]byte, error) {
	if err := manifest.validate(profile); err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(manifest)
	if err != nil || len(tokenManifestHeader)+len(encoded) > MaxTokenManifestBytes {
		return nil, errors.New("PKCS #11 composite key reference exceeds limit")
	}
	return append([]byte(tokenManifestHeader), encoded...), nil
}

// ParseTokenKeyManifest accepts only the exact version and profile.
func ParseTokenKeyManifest(data []byte, profile Profile) (TokenKeyManifest, error) {
	var manifest TokenKeyManifest
	if len(data) > MaxTokenManifestBytes ||
		!bytes.HasPrefix(data, []byte(tokenManifestHeader)) {
		return manifest, errors.New("invalid PKCS #11 composite key reference format")
	}
	decoder := json.NewDecoder(bytes.NewReader(data[len(tokenManifestHeader):]))
	opening, err := decoder.Token()
	if err != nil || opening != json.Delim('{') {
		return TokenKeyManifest{}, errors.New("invalid PKCS #11 composite key reference")
	}
	seen := make(map[string]bool, 3)
	for decoder.More() {
		field, err := decoder.Token()
		name, ok := field.(string)
		if err != nil || !ok || seen[name] {
			return TokenKeyManifest{}, errors.New("invalid PKCS #11 composite key reference field")
		}
		seen[name] = true
		var destination *string
		switch name {
		case "profile":
			destination = &manifest.Profile
		case "mlDsa":
			destination = &manifest.MLDSA
		case "traditional":
			destination = &manifest.Traditional
		default:
			return TokenKeyManifest{}, errors.New("invalid PKCS #11 composite key reference field")
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return TokenKeyManifest{}, errors.New("invalid PKCS #11 composite key reference value")
		}
		value = bytes.TrimSpace(value)
		if len(value) == 0 || value[0] != '"' ||
			json.Unmarshal(value, destination) != nil {
			return TokenKeyManifest{}, errors.New("invalid PKCS #11 composite key reference value")
		}
	}
	closing, err := decoder.Token()
	if err != nil || closing != json.Delim('}') {
		return TokenKeyManifest{}, errors.New("invalid PKCS #11 composite key reference")
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return TokenKeyManifest{}, errors.New("trailing PKCS #11 composite key reference data")
	}
	if err := manifest.validate(profile); err != nil {
		return TokenKeyManifest{}, err
	}
	return manifest, nil
}
