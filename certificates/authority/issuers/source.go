// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package issuers prepares local CA signers against pinned public registry
// records. Preparation grants no issuance rights and never activates trust.
package issuers

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/fileutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite/localkey"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/pkcs11"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/softkms"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/uri"
)

var (
	ErrSource   = errors.New("issuers: unavailable or mismatched signing key")
	ErrProof    = errors.New("issuers: proof of possession failed")
	ErrClose    = errors.New("issuers: signer cleanup failed")
	ErrPath     = errors.New("issuers: unapproved or unusable path")
	ErrConflict = errors.New("issuers: ambiguous generation or conflicting key role")
	ErrClosed   = errors.New("issuers: signer unavailable")
)

type provider uint8

const (
	local provider = iota + 1
	software
	token
)

// Source is a transient, local-only provider selection. The caller owns the
// password until opening completes, and the manager until all handles close.
// The catalog retains neither the password nor the Source.
type Source struct {
	mode        provider
	profile     decision.Algorithm
	ref, second string
	password    []byte
	manager     apiv1.KeyManager
	instance    registry.Digest
	binding     *issuerIdentity
}

// Format redacts provider names, key references and credentials in diagnostics.
func (Source) Format(f fmt.State, _ rune) {
	fmt.Fprint(f, "<issuer source>")
}

// Local selects one encrypted key file. Composite material remains in one
// encrypted PKCS#8 object. A SoftKMS reference cannot select this mode.
func Local(profile decision.Algorithm, path string, password []byte) Source {
	return Source{
		mode:     local,
		profile:  profile,
		ref:      path,
		password: password,
	}
}

// Software selects an explicit SoftKMS manager. Use a canonical composite
// reference for an indivisible pair, an absolute filename for a single key.
func Software(profile decision.Algorithm, manager *softkms.SoftKMS, reference string, password []byte) Source {
	return Source{
		mode:     software,
		profile:  profile,
		manager:  manager,
		ref:      reference,
		password: password,
	}
}

// Token selects one caller-opened PKCS #11 instance. The caller binds its
// stable non-secret configuration digest to that instance. For a composite,
// primary is the ML-DSA URI and second the traditional URI. Credentials
// belong to the manager, never to either key identifier.
func Token(profile decision.Algorithm, manager *pkcs11.PKCS11, instance registry.Digest, primary, second string) Source {
	return Source{
		mode:     token,
		profile:  profile,
		manager:  manager,
		instance: instance,
		ref:      primary,
		second:   second,
	}
}

// Reference preserves the local v1 format unless the operator bound this
// selection to a specific public issuer identity. Neither format proves
// possession. Reopening still verifies the complete key and a fresh challenge.
func (s Source) Reference() registry.Digest {
	local := s.localReference()
	if s.binding == nil {
		return local
	}
	if local != s.binding.local {
		return registry.Digest{}
	}
	return s.binding.common
}

type issuerIdentity struct {
	local, common registry.Digest
	spki          string
}

// BindIssuer returns an independently pinned local selection for an issuer.
// The common identity includes the provider class and the complete, typed
// SPKI (including both composite components). Paths and device addresses
// are checked locally and are never inputs to the shared plan.
func (s Source) BindIssuer(approvedLocal registry.Digest, spki []byte) (Source, error) {
	if s.binding != nil || approvedLocal == (registry.Digest{}) || s.localReference() != approvedLocal {
		return Source{}, ErrSource
	}
	_, profile, err := decision.ParseSigningKey(spki)
	if err != nil || profile != s.profile {
		return Source{}, ErrSource
	}
	h := sha256.New()
	h.Write([]byte("Bigfoot CA\x00issuer-signing-key\x00v2\x00"))
	h.Write([]byte{byte(s.mode)})
	h.Write(spki)
	var common registry.Digest
	copy(common[:], h.Sum(nil))
	s.binding = &issuerIdentity{local: approvedLocal, common: common, spki: string(spki)}
	return s, nil
}

func (s Source) matchesIdentity(spki []byte) bool {
	return s.binding == nil || (s.Reference() != (registry.Digest{}) && s.binding.spki == string(spki))
}

func (s Source) localReference() registry.Digest {
	if !s.valid() {
		return registry.Digest{}
	}
	h := sha256.New()
	h.Write([]byte("Bigfoot CA\x00issuer-source\x00v1\x00"))
	h.Write([]byte{byte(s.mode)})
	h.Write(s.instance[:])
	h.Write(binary.BigEndian.AppendUint32(nil, s.profile.Bits))
	for _, part := range [...]string{s.profile.Name, s.profile.Curve, s.ref, s.second} {
		h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(part))))
		h.Write([]byte(part))
	}
	var out registry.Digest
	copy(out[:], h.Sum(nil))
	return out
}

func fileSelection(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path && !strings.HasPrefix(path, "\\") &&
		!strings.ContainsAny(path, "\r\n\x00")
}

func tokenSelection(name string) bool {
	if len(name) > composite.MaxTokenManifestBytes {
		return false
	}
	u, err := uri.ParseWithScheme("pkcs11", name)
	if err != nil || u.RawQuery != "" || u.Fragment != "" || u.Host != "" || u.Path != "" || len(u.Values) == 0 {
		return false
	}
	for field, values := range u.Values {
		if (field != "object" && field != "id") || len(values) != 1 || values[0] == "" {
			return false
		}
	}
	return true
}

func (s Source) valid() bool {
	pair := capability.IsComposite(s.profile.Name)
	switch s.mode {
	case local:
		return len(s.password) > 0 && fileSelection(s.ref)
	case software:
		manager, ok := s.manager.(*softkms.SoftKMS)
		if !ok || manager == nil || len(s.password) == 0 {
			return false
		}
		if pair {
			return softkms.ValidateCompositeSelection(&apiv1.Options{Type: apiv1.SoftKMS}, s.ref) == nil
		}
		return fileSelection(s.ref)
	case token:
		manager, ok := s.manager.(*pkcs11.PKCS11)
		if !ok || manager == nil || s.instance == (registry.Digest{}) || !tokenSelection(s.ref) {
			return false
		}
		if pair {
			if !tokenSelection(s.second) {
				return false
			}
			profile, err := composite.ProfileFromName(s.profile.Name)
			if err != nil {
				return false
			}
			_, err = composite.MarshalTokenKeyManifest(composite.TokenKeyManifest{
				Profile:     s.profile.Name,
				MLDSA:       s.ref,
				Traditional: s.second,
			}, profile)
			return err == nil
		}
		return s.second == ""
	default:
		return false
	}
}

// The native file path and the software manager both consume the bounded
// bytes of one encrypted PEM object. Never prompt, follow a final symlink,
// fall through to a manager-specific filename or accept a trailing key.
func encryptedPEM(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > composite.MaxTransportPEMObjectBytes {
		return nil, ErrSource
	}
	file, err := fileutil.OpenRegularReadOnly(path)
	if err != nil {
		return nil, ErrSource
	}
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return nil, errors.Join(ErrSource, closeFile(file))
	}
	data, readErr := io.ReadAll(io.LimitReader(file, composite.MaxTransportPEMObjectBytes+1))
	closeErr := closeFile(file)
	if readErr != nil || closeErr != nil || len(data) > composite.MaxTransportPEMObjectBytes {
		clear(data)
		return nil, errors.Join(ErrSource, closeErr)
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "ENCRYPTED PRIVATE KEY" || len(block.Headers) != 0 ||
		len(bytes.TrimSpace(rest)) != 0 || bytes.Count(data, []byte("-----BEGIN ")) != 1 ||
		!bytes.HasPrefix(data, []byte("-----BEGIN ENCRYPTED PRIVATE KEY-----")) {
		clear(data)
		return nil, ErrSource
	}
	return data, nil
}

func closeFile(file *os.File) error {
	if file.Close() != nil {
		return ErrClose
	}
	return nil
}

func (s Source) openPair(profile composite.Profile, spki []byte) (*composite.KMSSigner, error) {
	switch s.mode {
	case local:
		return localkey.OpenEncryptedKMS(s.ref, profile, spki, s.password)
	case software:
		pq, trad, err := softkms.CompositeReferences(s.ref, s.password)
		if err != nil {
			return nil, ErrSource
		}
		return composite.OpenKMSSigner(s.manager, profile, pq, trad, spki, limits())
	case token:
		return composite.OpenKMSSigner(s.manager, profile,
			composite.KMSKeyReference{Name: s.ref}, composite.KMSKeyReference{Name: s.second}, spki, limits())
	default:
		return nil, ErrSource
	}
}

func (s Source) openSingle() (crypto.Signer, error) {
	manager := s.manager
	request := &apiv1.CreateSignerRequest{}
	if s.mode == token {
		request.SigningKey = s.ref
		if s.profile.Name == "Ed25519" || capability.IsMLDSA(s.profile.Name) || capability.IsSLH(s.profile.Name) {
			request.SignatureProfile = s.profile.Name
		}
	} else {
		data, err := encryptedPEM(s.ref)
		if err != nil {
			return nil, err
		}
		defer clear(data)
		if s.mode == local {
			manager = &softkms.SoftKMS{}
		}
		request.SigningKeyPEM = data
		request.Password = s.password
	}
	return manager.CreateSigner(request)
}
