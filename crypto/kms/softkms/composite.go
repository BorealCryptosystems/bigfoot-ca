// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package softkms

import (
	"crypto/subtle"
	"errors"
	"net/url"
	"path/filepath"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite/localkey"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/apiv1"
)

const (
	compositePrefix = "softkms:composite="
	pqPart          = ";part=ml-dsa"
	traditionalPart = ";part=traditional"
)

// These public selection diagnostics never include a key path, URI or credential.
const (
	CompositeOptionsReason   = "composite SoftKMS requires explicit kms.type=softkms without additional provider options"
	CompositeReferenceReason = "composite SoftKMS requires a canonical softkms:composite reference to an absolute path"
	CompositeManagerReason   = "a SoftKMS composite reference requires kms.type=softkms"
)

var errPair = errors.New("invalid SoftKMS composite key reference or credentials")

// CompositeReference returns the canonical reference to one indivisible
// software pair. No network location, relative path or query is accepted.
func CompositeReference(path string) (string, error) {
	if len(path) > 4096 || !filepath.IsAbs(path) || filepath.Clean(path) != path ||
		strings.HasPrefix(path, `\`) || strings.ContainsAny(path, "\x00\r\n") {
		return "", errPair
	}
	return compositePrefix + url.QueryEscape(path), nil
}

func pairPath(ref string) (string, error) {
	encoded, ok := strings.CutPrefix(ref, compositePrefix)
	if !ok || len(encoded) > 3*4096 {
		return "", errPair
	}
	path, err := url.QueryUnescape(encoded)
	if err != nil {
		return "", errPair
	}
	actual, err := CompositeReference(path)
	if err != nil || actual != ref {
		return "", errPair
	}
	return path, nil
}

// ValidateCompositeSelection checks the explicit software mode and its pair
// reference before opening any provider. Omitted configuration selects local
// mode, which must not consume a SoftKMS reference.
func ValidateCompositeSelection(options *apiv1.Options, ref string) error {
	if options != nil {
		kind, err := options.GetType()
		if err != nil {
			return errPair
		}
		if kind == apiv1.SoftKMS {
			if *options != (apiv1.Options{Type: apiv1.SoftKMS}) {
				return errors.New(CompositeOptionsReason)
			}
			if _, err := pairPath(ref); err != nil {
				return errors.New(CompositeReferenceReason)
			}
			return nil
		}
	}
	if strings.HasPrefix(strings.ToLower(ref), "softkms:") {
		return errors.New(CompositeManagerReason)
	}
	return nil
}

// CompositeReferences returns the two role-specific references in fixed
// order. Password is borrowed for enrollment/opening only.
func CompositeReferences(ref string, password []byte) (composite.KMSKeyReference, composite.KMSKeyReference, error) {
	if _, err := pairPath(ref); err != nil || len(password) == 0 {
		return composite.KMSKeyReference{}, composite.KMSKeyReference{}, errPair
	}
	return composite.KMSKeyReference{Name: ref + pqPart, Password: password},
		composite.KMSKeyReference{Name: ref + traditionalPart, Password: password}, nil
}

// The domain separates the software provider's object from a local CA key
// even if an operator supplies the same password and physical file path.
func pairPassword(password []byte) []byte {
	return append([]byte("Bigfoot SoftKMS composite v1\x00"), password...)
}

// CreateCompositePair creates both components exclusively, in one encrypted
// object, without exporting a component key or writing a second private copy.
func (k *SoftKMS) CreateCompositePair(ref string, profile composite.Profile, password []byte) ([]byte, error) {
	path, err := pairPath(ref)
	if err != nil || k == nil || len(password) == 0 {
		return nil, errPair
	}
	secret := pairPassword(password)
	defer clear(secret)
	return localkey.CreateEncrypted(path, profile, secret)
}

func pairedPath(pq, traditional composite.KMSKeyReference) (string, error) {
	name, ok := strings.CutSuffix(pq.Name, pqPart)
	if !ok || traditional.Name != name+traditionalPart || len(pq.Password) == 0 || subtle.ConstantTimeCompare(pq.Password, traditional.Password) != 1 {
		return "", errPair
	}
	return pairPath(name)
}

// EnrollCompositePair reads only the public pair. Individual component
// references cannot be used by the ordinary single-key API.
func (k *SoftKMS) EnrollCompositePair(profile composite.Profile, pq, traditional composite.KMSKeyReference) (*composite.PublicKey, error) {
	path, err := pairedPath(pq, traditional)
	if err != nil || k == nil {
		return nil, errPair
	}
	secret := pairPassword(pq.Password)
	defer clear(secret)
	key, err := localkey.EncryptedPublicKey(path, secret)
	if err != nil || key.Profile() != profile {
		return nil, errPair
	}
	return key, nil
}

// OpenCompositePair binds the entire pair to the certificate before either
// signer becomes available. The returned handle owns both components.
func (k *SoftKMS) OpenCompositePair(profile composite.Profile, pq, traditional composite.KMSKeyReference, spki []byte) (*composite.KMSSigner, error) {
	path, err := pairedPath(pq, traditional)
	if err != nil || k == nil {
		return nil, errPair
	}
	secret := pairPassword(pq.Password)
	defer clear(secret)
	signer, err := localkey.OpenEncryptedKMS(path, profile, spki, secret)
	if err != nil {
		return nil, errPair
	}
	return signer, nil
}
