// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package issuers

import (
	"io"
	"path/filepath"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/fileutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/apiv1"
)

// Algorithm returns the public profile declared at source selection.
// Open independently checks the profile and the provider's possession.
func (s Source) Algorithm() decision.Algorithm {
	return s.profile
}

// MatchesSelection checks a single-issuer configuration against a local
// source without exposing its credentials. The caller binds tokenInstance
// to the configured manager when opening it. Omitted provider and explicit
// SoftKMS are distinct. Resolve relative filenames as in the existing loader.
func (s Source) MatchesSelection(key string, options *apiv1.Options, tokenInstance registry.Digest) bool {
	if !s.valid() || key == "" {
		return false
	}
	if options == nil {
		path, err := filepath.Abs(key)
		return err == nil && s.mode == local && s.ref == path
	}
	kind, err := options.GetType()
	if err != nil || options.Validate() != nil {
		return false
	}
	switch kind {
	case apiv1.SoftKMS:
		if s.mode != software {
			return false
		}
		if capability.IsComposite(s.profile.Name) {
			return s.ref == key
		}
		path, err := filepath.Abs(key)
		return err == nil && s.ref == path
	case apiv1.PKCS11:
		if s.mode != token || tokenInstance != s.instance {
			return false
		}
		if !capability.IsComposite(s.profile.Name) {
			return s.ref == key
		}
		file, err := fileutil.OpenRegularReadOnly(key)
		if err != nil {
			return false
		}
		data, readErr := io.ReadAll(io.LimitReader(file, composite.MaxTokenManifestBytes+1))
		if file.Close() != nil || readErr != nil {
			return false
		}
		profile, err := composite.ProfileFromName(s.profile.Name)
		if err != nil {
			return false
		}
		m, err := composite.ParseTokenKeyManifest(data, profile)
		return err == nil && m.MLDSA == s.ref && m.Traditional == s.second
	default:
		return false
	}
}
