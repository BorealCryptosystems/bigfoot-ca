// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

// The listener is not a native enrollment adapter. Only a dedicated
// local service signer, or a separately provisioned TLS identity, may
// be used here. No default selection from the enrollment policy.
func (a *Authority) protectService(spki []byte, generated bool) error {
	if !a.UsesIssuerRuntime() {
		return nil
	}
	snap := a.issuerRuntime.snapshot()
	if snap == nil || a.mtcRole {
		return ErrRevisionRequired
	}
	leaf, err := identity.ParseSPKI(spki)
	if err != nil {
		return err
	}
	var signer *identity.PublicKey
	if generated {
		if casapi.TypeOf(a.x509CAService) != casapi.SoftCAS || len(a.intermediateX509Certs) == 0 || a.intermediateX509Certs[0] == nil {
			return ErrRevisionRequired
		}
		public, err := identity.ParseSPKI(a.intermediateX509Certs[0].RawSubjectPublicKeyInfo)
		if err != nil {
			return err
		}
		signer = &public
	}
	keys, err := a.enrollmentRoles()
	if err != nil {
		return err
	}
	x := snap.lists
	return x.guard.ReserveServiceRoles(context.Background(), x.store, snap.revision, leaf, signer, keys)
}

func (a *Authority) enrollmentRoles() ([]identity.PublicKey, error) {
	a.adminMutex.RLock()
	defer a.adminMutex.RUnlock()
	if a.provisioners == nil {
		return nil, ErrRevisionRequired
	}
	var keys []identity.PublicKey
	if cfg := a.config.RAOperations; cfg != nil {
		pub, err := cfg.VerificationKey()
		if err != nil {
			return nil, err
		}
		key, err := enrollmentKey(&provisioner.JWK{Key: pub})
		if err != nil {
			return nil, err
		}
		keys = append(keys, key)
	}
	cursor := ""
	for total := 0; ; {
		rows, next := a.provisioners.Find(cursor, provisioner.DefaultProvisionersMax)
		total += len(rows)
		if total > registry.MaxPlanBindings || next != "" && (next == cursor || len(rows) == 0) {
			return nil, registry.ErrInvalid
		}
		for _, p := range rows {
			if device, ok := p.(*provisioner.SCEP); ok {
				if device == nil {
					return nil, registry.ErrInvalid
				}
				cert, signer := device.GetSigner()
				decryption, decrypter := device.GetDecrypter()
				signingKey, err := scepRole(cert, signer)
				if err != nil {
					return nil, err
				}
				decryptionKey, err := scepRole(decryption, decrypter)
				if err != nil {
					return nil, err
				}
				if signingKey != nil {
					keys = append(keys, *signingKey)
				}
				if decryptionKey != nil && (signingKey == nil || !decryptionKey.Equal(*signingKey)) {
					keys = append(keys, *decryptionKey)
				}
				continue
			}
			jwk, ok := p.(*provisioner.JWK)
			if !ok {
				continue
			}
			if jwk == nil || jwk.Key == nil || jwk.Key.Key == nil {
				return nil, registry.ErrInvalid
			}
			key, err := enrollmentKey(jwk)
			if err != nil {
				return nil, err
			}
			keys = append(keys, key)
		}
		if next == "" {
			return keys, nil
		}
		cursor = next
	}
}

func enrollmentKey(jwk *provisioner.JWK) (identity.PublicKey, error) {
	var der []byte
	var err error
	switch v := jwk.Key.Key.(type) {
	case *composite.PublicKey:
		der, err = composite.MarshalSubjectPublicKeyInfo(v, issuerDERLimits)
	case *slhdsa.PublicKey:
		der, err = slhdsa.MarshalSPKI(v)
	default:
		der, err = x509.MarshalPKIXPublicKey(v)
	}
	if err != nil {
		return identity.PublicKey{}, registry.ErrInvalid
	}
	return identity.ParseSPKI(der)
}

// A provisioner can use the same RSA credential for both SCEP roles.
// Compare the actual handles with the certificates before claiming them.
func scepRole(cert *x509.Certificate, key interface{ Public() crypto.PublicKey }) (*identity.PublicKey, error) {
	if cert == nil && key == nil {
		return nil, nil
	}
	if cert == nil || key == nil {
		return nil, registry.ErrInvalid
	}
	raw, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil || !bytes.Equal(raw, cert.RawSubjectPublicKeyInfo) {
		return nil, registry.ErrConflict
	}
	public, err := identity.ParseSPKI(raw)
	if err != nil {
		return nil, err
	}
	return &public, nil
}

// A service CAS response must carry the pinned online issuer and verify
// under exactly one configured anchor, independent of client trust.
func (a *Authority) verifyGeneratedService(cert *tls.Certificate, names []string) error {
	if !a.UsesIssuerRuntime() {
		return nil
	}
	if cert == nil || cert.Leaf == nil || len(cert.Certificate) < 2 || len(a.intermediateX509Certs) == 0 ||
		!bytes.Equal(cert.Certificate[1], a.intermediateX509Certs[0].Raw) || composite.CheckTransportChain(cert.Certificate) != nil {
		return registry.ErrConflict
	}
	var verified *x509.Certificate
	for _, root := range a.rootX509Certs {
		if root != nil && VerifyServiceTLSIdentity(cert, root, names) == nil {
			if verified != nil && !bytes.Equal(verified.Raw, root.Raw) {
				return registry.ErrConflict
			}
			verified = root
		}
	}
	if verified == nil {
		return registry.ErrConflict
	}
	return nil
}
