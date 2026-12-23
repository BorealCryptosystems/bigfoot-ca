// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

type compositeHTTPProfile struct {
	root, issuer, subject composite.Profile
}

func (p compositeHTTPProfile) policy() *provisioner.SignaturePolicy {
	if p.issuer == p.subject {
		return nil
	}
	name, _ := p.subject.Name()
	return &provisioner.SignaturePolicy{AllowedProfiles: []string{name}}
}

func compositeHTTPProfiles() []compositeHTTPProfile {
	var result []compositeHTTPProfile
	for _, p := range []composite.Profile{composite.MLDSA44Ed25519, composite.MLDSA65P256, composite.MLDSA87P384} {
		result = append(result, compositeHTTPProfile{root: p, issuer: p, subject: p})
	}
	var available []composite.Profile
	for _, p := range composite.Profiles() {
		if p.Available() {
			available = append(available, p)
		}
	}
	for i, issuer := range available {
		root := composite.MLDSA44Ed25519
		if root == issuer {
			root = composite.MLDSA87P384
		}
		result = append(result, compositeHTTPProfile{
			root: root, issuer: issuer, subject: available[(i+1)%len(available)],
		})
	}
	return result
}
