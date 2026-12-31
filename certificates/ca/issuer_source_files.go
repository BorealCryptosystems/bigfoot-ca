// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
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
	// LocalKeyRef pins the exact local selection when KeyRef binds a shared public identity.
	LocalKeyRef string          `json:"localKeyRef,omitempty"`
	KeyRef      string          `json:"keyRef"`
	Local       *IssuerFileKey  `json:"local,omitempty"`
	Software    *IssuerFileKey  `json:"softkms,omitempty"`
	Token       *IssuerTokenKey `json:"pkcs11,omitempty"`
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

// issuerSourceReader shares provider selection between initialization and
// reopening. The owner closes managers; clearSecrets releases read buffers.
type issuerSourceReader struct {
	owner    *LocalIssuerService
	managers map[string]IssuerTokenManager
	opened   map[string]*pkcs11.PKCS11
	software *softkms.SoftKMS
	secrets  [][]byte
}

func newIssuerSourceReader(owner *LocalIssuerService, definitions []IssuerTokenManager) (*issuerSourceReader, error) {
	r := &issuerSourceReader{
		owner:    owner,
		managers: map[string]IssuerTokenManager{},
		opened:   map[string]*pkcs11.PKCS11{},
	}
	for _, m := range definitions {
		if m.Name == "" || r.managers[m.Name].Name != "" {
			return nil, ErrIssuerServiceFile
		}
		if _, err := IssuerTokenInstance(m.URI); err != nil {
			return nil, err
		}
		r.managers[m.Name] = m
	}
	return r, nil
}

func (r *issuerSourceReader) clearSecrets() {
	for _, secret := range r.secrets {
		clear(secret)
	}
}

func (r *issuerSourceReader) password(path string) ([]byte, error) {
	data, err := readIssuerFile(path, 4096)
	if err != nil {
		return nil, err
	}
	r.secrets = append(r.secrets, data)
	data = bytes.TrimRightFunc(data, unicode.IsSpace)
	if len(data) == 0 {
		return nil, ErrIssuerServiceFile
	}
	return data, nil
}

func (r *issuerSourceReader) source(ctx context.Context, entry IssuerSourceFile, profile decision.Algorithm, spki []byte, index int) (issuers.Source, error) {
	if err := ctx.Err(); err != nil {
		return issuers.Source{}, err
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
		return issuers.Source{}, ErrIssuerServiceFile
	}
	var source issuers.Source
	if key := entry.Local; key != nil {
		pass, err := r.password(key.PasswordFile)
		if err != nil {
			return source, err
		}
		source = issuers.Local(profile, key.Reference, pass)
	} else if key := entry.Software; key != nil {
		pass, err := r.password(key.PasswordFile)
		if err != nil {
			return source, err
		}
		if r.software == nil {
			manager, lease, openErr := r.owner.providerPool().acquire("softkms", func() (apiv1.KeyManager, error) {
				return softkms.New(ctx, apiv1.Options{Type: apiv1.SoftKMS})
			})
			err = openErr
			if err != nil {
				return source, ErrIssuerServiceFile
			}
			r.software = manager.(*softkms.SoftKMS)
			r.owner.managers = append(r.owner.managers, lease)
		}
		source = issuers.Software(profile, r.software, key.Reference, pass)
	} else {
		key := entry.Token
		m, exists := r.managers[key.Manager]
		if !exists {
			return source, ErrIssuerServiceFile
		}
		instance, err := IssuerTokenInstance(m.URI)
		if err != nil {
			return source, err
		}
		manager := r.opened[m.Name]
		if manager == nil {
			opened, lease, openErr := r.owner.providerPool().acquire("pkcs11:"+m.URI, func() (apiv1.KeyManager, error) {
				var pin []byte
				if m.PINFile != "" {
					var err error
					pin, err = r.password(m.PINFile)
					if err != nil {
						return nil, err
					}
				}
				return pkcs11.New(ctx, apiv1.Options{Type: apiv1.PKCS11, URI: m.URI, Pin: string(pin)})
			})
			err = openErr
			if err != nil {
				return source, fmt.Errorf("issuer source %d: PKCS#11 manager unavailable", index+1)
			}
			manager = opened.(*pkcs11.PKCS11)
			r.owner.managers = append(r.owner.managers, lease)
			r.opened[m.Name] = manager
		}
		source = issuers.Token(profile, manager, instance, key.Primary, key.Second)
	}
	if source.Reference() == (registry.Digest{}) {
		return issuers.Source{}, issuers.ErrSource
	}
	if entry.LocalKeyRef != "" {
		local, err := issuerDigest(entry.LocalKeyRef)
		if err != nil {
			return issuers.Source{}, issuers.ErrSource
		}
		return source.BindIssuer(local, spki)
	}
	return source, nil
}

func (s *LocalIssuerService) openSources(ctx context.Context, store *registry.Store, doc IssuerServiceFile, plan registry.RevisionSpec) (map[registry.Digest]issuers.Source, func(), error) {
	if store == nil {
		return nil, func() {}, ErrIssuerServiceFile
	}
	reader, err := newIssuerSourceReader(s, doc.TokenManagers)
	if err != nil {
		return nil, func() {}, err
	}
	profiles := map[registry.Digest]registry.IssuerSpec{}
	for _, v := range plan.Issuers {
		if v.State != decision.Retired {
			profiles[v.KeyRef] = v
		}
	}
	if len(profiles) != len(doc.Sources) {
		return nil, reader.clearSecrets, ErrIssuerServiceFile
	}
	sources := map[registry.Digest]issuers.Source{}
	for index, entry := range doc.Sources {
		ref, err := issuerDigest(entry.KeyRef)
		spec, exists := profiles[ref]
		if err != nil || !exists || sources[ref].Reference() != (registry.Digest{}) {
			return nil, reader.clearSecrets, ErrIssuerServiceFile
		}
		var spki []byte
		if entry.LocalKeyRef != "" {
			chain, err := store.LoadPath(spec.Path)
			if err != nil {
				return nil, reader.clearSecrets, err
			}
			if chain.KeyRef != ref || len(chain.DER) == 0 {
				return nil, reader.clearSecrets, issuers.ErrSource
			}
			cert, err := x509.ParseCertificate(chain.DER[len(chain.DER)-1])
			if err != nil {
				return nil, reader.clearSecrets, issuers.ErrSource
			}
			spki = cert.RawSubjectPublicKeyInfo
		}
		source, err := reader.source(ctx, entry, spec.Profile, spki, index)
		if err != nil {
			return nil, reader.clearSecrets, err
		}
		if source.Reference() != ref {
			return nil, reader.clearSecrets, issuers.ErrSource
		}
		sources[ref] = source
	}
	// With a local operator endpoint a named manager can be reserved for
	// enrollment. All definitions were parsed above. No connection is opened
	// until the local operator declares a key on that manager.
	if len(reader.opened) != len(reader.managers) && doc.OperatorSocket == "" {
		return nil, reader.clearSecrets, ErrIssuerServiceFile
	}
	return sources, reader.clearSecrets, nil
}
