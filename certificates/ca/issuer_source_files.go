// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"unicode"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/issuers"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/pkcs11"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/softkms"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/uri"
)

// IssuerSourceFile selects exactly one provider mode for a public keyRef.
// The algorithm is obtained from the approved issuer plan, never overridden.
type IssuerSourceFile struct {
	KeyRef   string          `json:"keyRef"`
	Local    *IssuerFileKey  `json:"local,omitempty"`
	Software *IssuerFileKey  `json:"softkms,omitempty"`
	Token    *IssuerTokenKey `json:"pkcs11,omitempty"`
}

// IssuerFileKey refers to an existing encrypted key and its password file.
// In SoftKMS mode Reference may be an existing composite SoftKMS URI.
type IssuerFileKey struct {
	Reference    string `json:"reference"`
	PasswordFile string `json:"passwordFile"`
}

// IssuerTokenKey keeps both composite components in the same named manager.
// Second must be absent for a non-composite key.
type IssuerTokenKey struct {
	Manager string `json:"manager"`
	Primary string `json:"primary"`
	Second  string `json:"second,omitempty"`
}

// IssuerTokenManager contains a public PKCS#11 URI and an optional PIN file.
// Inline PINs, pin-source and URI query parameters are refused. Empty PINFile
// selects a token that does not require login, as supported by the provider.
type IssuerTokenManager struct {
	Name    string `json:"name"`
	URI     string `json:"uri"`
	PINFile string `json:"pinFile,omitempty"`
}

// IssuerTokenInstance identifies the exact public provider configuration.
// Initialization and reopening must retain the same URI. This digest does
// not replace the provider's key proof or module validation.
func IssuerTokenInstance(raw string) (registry.Digest, error) {
	u, err := uri.ParseWithScheme("pkcs11", raw)
	if err != nil || u.RawQuery != "" || u.Fragment != "" || u.Host != "" || u.Path != "" {
		return registry.Digest{}, ErrIssuerServiceFile
	}
	for key, values := range u.Values {
		switch key {
		case "module-path", "module-sha256", "token", "serial", "slot-id", "max-sessions", "sign-timeout":
		default:
			return registry.Digest{}, ErrIssuerServiceFile
		}
		if len(values) != 1 || values[0] == "" {
			return registry.Digest{}, ErrIssuerServiceFile
		}
	}
	if !issuerFilePath(u.Get("module-path")) {
		return registry.Digest{}, ErrIssuerServiceFile
	}
	return sha256.Sum256([]byte("Bigfoot CA\x00issuer-token-manager\x00v1\x00" + raw)), nil
}

func issuerDigest(raw string) (registry.Digest, error) {
	var digest registry.Digest
	decoded, err := hex.DecodeString(raw)
	if err != nil || len(decoded) != len(digest) || hex.EncodeToString(decoded) != raw {
		return digest, ErrIssuerServiceFile
	}
	copy(digest[:], decoded)
	if digest == (registry.Digest{}) {
		return digest, ErrIssuerServiceFile
	}
	return digest, nil
}

func (s *LocalIssuerService) openSources(ctx context.Context, doc IssuerServiceFile, plan registry.RevisionSpec) (map[registry.Digest]issuers.Source, func(), error) {
	var secrets [][]byte
	clearSecrets := func() {
		for _, secret := range secrets {
			clear(secret)
		}
	}
	password := func(path string) ([]byte, error) {
		// Match the existing command password-file convention, with a bound.
		data, err := readIssuerFile(path, 4096)
		if err != nil {
			return nil, err
		}
		secrets = append(secrets, data)
		data = bytes.TrimRightFunc(data, unicode.IsSpace)
		if len(data) == 0 {
			return nil, ErrIssuerServiceFile
		}
		return data, nil
	}
	profiles := map[registry.Digest]decision.Algorithm{}
	for _, v := range plan.Issuers {
		if v.State != decision.Retired {
			profiles[v.KeyRef] = v.Profile
		}
	}
	if len(profiles) != len(doc.Sources) {
		return nil, clearSecrets, ErrIssuerServiceFile
	}
	managers := map[string]IssuerTokenManager{}
	for _, m := range doc.TokenManagers {
		if m.Name == "" || managers[m.Name].Name != "" {
			return nil, clearSecrets, ErrIssuerServiceFile
		}
		if _, err := IssuerTokenInstance(m.URI); err != nil {
			return nil, clearSecrets, err
		}
		managers[m.Name] = m
	}
	opened := map[string]*pkcs11.PKCS11{}
	var software *softkms.SoftKMS
	sources := map[registry.Digest]issuers.Source{}
	for index, entry := range doc.Sources {
		if err := ctx.Err(); err != nil {
			return nil, clearSecrets, err
		}
		ref, err := issuerDigest(entry.KeyRef)
		profile, exists := profiles[ref]
		if err != nil || !exists || sources[ref].Reference() != (registry.Digest{}) {
			return nil, clearSecrets, ErrIssuerServiceFile
		}
		modes := 0
		if entry.Local != nil {
			modes++
		}
		if entry.Software != nil {
			modes++
		}
		if entry.Token != nil {
			modes++
		}
		if modes != 1 {
			return nil, clearSecrets, ErrIssuerServiceFile
		}
		var source issuers.Source
		if key := entry.Local; key != nil {
			pass, err := password(key.PasswordFile)
			if err != nil {
				return nil, clearSecrets, err
			}
			source = issuers.Local(profile, key.Reference, pass)
		} else if key := entry.Software; key != nil {
			pass, err := password(key.PasswordFile)
			if err != nil {
				return nil, clearSecrets, err
			}
			if software == nil {
				software, err = softkms.New(ctx, apiv1.Options{Type: apiv1.SoftKMS})
				if err != nil {
					return nil, clearSecrets, ErrIssuerServiceFile
				}
				s.managers = append(s.managers, software)
			}
			source = issuers.Software(profile, software, key.Reference, pass)
		} else {
			key := entry.Token
			m, exists := managers[key.Manager]
			if !exists {
				return nil, clearSecrets, ErrIssuerServiceFile
			}
			instance, err := IssuerTokenInstance(m.URI)
			if err != nil {
				return nil, clearSecrets, err
			}
			manager := opened[m.Name]
			if manager == nil {
				var pin []byte
				if m.PINFile != "" {
					pin, err = password(m.PINFile)
					if err != nil {
						return nil, clearSecrets, err
					}
				}
				manager, err = pkcs11.New(ctx, apiv1.Options{Type: apiv1.PKCS11, URI: m.URI, Pin: string(pin)})
				if err != nil {
					return nil, clearSecrets, fmt.Errorf("issuer source %d: PKCS#11 manager unavailable", index+1)
				}
				s.managers = append(s.managers, manager)
				opened[m.Name] = manager
			}
			source = issuers.Token(profile, manager, instance, key.Primary, key.Second)
		}
		if source.Reference() != ref {
			return nil, clearSecrets, issuers.ErrSource
		}
		sources[ref] = source
	}
	if len(opened) != len(managers) {
		return nil, clearSecrets, ErrIssuerServiceFile
	}
	return sources, clearSecrets, nil
}
