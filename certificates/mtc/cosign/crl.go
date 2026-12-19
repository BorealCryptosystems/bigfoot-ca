// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package cosign

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
)

// SignDirectCRL is the CA key's narrowly scoped RFC 5280 exception to MTC
// subtree signing. It never exposes the signer to callers and refuses scoped
// or delta CRLs. The caller must validate the issuer's MTC capability.
func (v *View) SignDirectCRL(issuer *x509.Certificate,
	list *x509.RevocationList,
) ([]byte, error) {
	if v == nil || v.fenced || v.db == nil || v.signer == nil ||
		issuer == nil || list == nil || !issuer.IsCA ||
		issuer.KeyUsage&x509.KeyUsageCRLSign == 0 ||
		len(list.ExtraExtensions) != 0 {
		return nil, ErrView
	}
	spki, err := x509.MarshalPKIXPublicKey(v.signer.public)
	if err != nil || !bytes.Equal(spki, issuer.RawSubjectPublicKeyInfo) {
		return nil, ErrView
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	return x509.CreateRevocationList(rand.Reader, list, issuer,
		v.signer.private)
}
