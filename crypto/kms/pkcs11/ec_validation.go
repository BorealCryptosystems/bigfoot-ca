//go:build cgo && !nopkcs11

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package pkcs11

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/asn1"
	"errors"

	"github.com/miekg/pkcs11"
)

func (b *pqBackend) requireECMechanisms() error {
	return b.withClassicalSession(false, func(ctx pqCryptoki, _ pkcs11.SessionHandle) error {
		if err := pqMechanismAvailable(ctx, b.slot,
			pkcs11.CKM_EC_KEY_PAIR_GEN, pkcs11.CKF_GENERATE_KEY_PAIR); err != nil {
			return err
		}
		return pqMechanismAvailable(ctx, b.slot, pkcs11.CKM_ECDSA, pkcs11.CKF_SIGN)
	})
}

func ecCurveParameters(public *ecdsa.PublicKey) (elliptic.Curve, []byte, crypto.Hash, error) {
	if public == nil || public.Curve == nil || public.X == nil || public.Y == nil ||
		!public.Curve.IsOnCurve(public.X, public.Y) {
		return nil, nil, 0, errors.New("invalid PKCS #11 EC public key")
	}
	var oid asn1.ObjectIdentifier
	var hash crypto.Hash
	switch public.Curve {
	case elliptic.P256():
		oid = asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7}
		hash = crypto.SHA256
	case elliptic.P384():
		oid = asn1.ObjectIdentifier{1, 3, 132, 0, 34}
		hash = crypto.SHA384
	case elliptic.P521():
		oid = asn1.ObjectIdentifier{1, 3, 132, 0, 35}
		hash = crypto.SHA512
	default:
		return nil, nil, 0, errors.New("unsupported PKCS #11 EC curve")
	}
	encoded, err := asn1.Marshal(oid)
	if err != nil {
		return nil, nil, 0, errors.New("cannot encode PKCS #11 EC curve")
	}
	return public.Curve, encoded, hash, nil
}

func (b *pqBackend) validateTraditionalEC(name string, expected *ecdsa.PublicKey) error {
	curve, curveDER, _, err := ecCurveParameters(expected)
	if err != nil {
		return errors.New("invalid PKCS #11 EC signer")
	}
	id, label, err := parsePQObject(name)
	if err != nil {
		return err
	}
	selector := pqProfile{kind: pqECDSA}
	err = b.withClassicalSession(false, func(ctx pqCryptoki, session pkcs11.SessionHandle) error {
		if err := pqMechanismAvailable(ctx, b.slot, pkcs11.CKM_ECDSA, pkcs11.CKF_SIGN); err != nil {
			return err
		}
		private, err := pqFindObject(ctx, session, pkcs11.CKO_PRIVATE_KEY, id, label, selector)
		if err != nil {
			return err
		}
		attributes, err := pqReadAttributes(ctx, session, private,
			pkcs11.CKA_KEY_TYPE, pkcs11.CKA_EC_PARAMS,
			pkcs11.CKA_SENSITIVE, pkcs11.CKA_EXTRACTABLE,
			pkcs11.CKA_SIGN, pkcs11.CKA_TOKEN, pkcs11.CKA_PRIVATE,
			pkcs11.CKA_LOCAL, pkcs11.CKA_ALWAYS_SENSITIVE,
			pkcs11.CKA_NEVER_EXTRACTABLE)
		if err != nil || !bytes.Equal(attributes[pkcs11.CKA_EC_PARAMS], curveDER) ||
			!bytes.Equal(attributes[pkcs11.CKA_KEY_TYPE],
				pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, pkcs11.CKK_EC).Value) ||
			!bytes.Equal(attributes[pkcs11.CKA_SENSITIVE], []byte{1}) ||
			!bytes.Equal(attributes[pkcs11.CKA_EXTRACTABLE], []byte{0}) ||
			!bytes.Equal(attributes[pkcs11.CKA_SIGN], []byte{1}) ||
			!bytes.Equal(attributes[pkcs11.CKA_TOKEN], []byte{1}) ||
			!bytes.Equal(attributes[pkcs11.CKA_PRIVATE], []byte{1}) ||
			!bytes.Equal(attributes[pkcs11.CKA_LOCAL], []byte{1}) ||
			!bytes.Equal(attributes[pkcs11.CKA_ALWAYS_SENSITIVE], []byte{1}) ||
			!bytes.Equal(attributes[pkcs11.CKA_NEVER_EXTRACTABLE], []byte{1}) {
			return errors.New("PKCS #11 EC private key attributes mismatch")
		}
		public, err := pqFindObject(ctx, session, pkcs11.CKO_PUBLIC_KEY, id, label, selector)
		if err != nil {
			return err
		}
		attributes, err = pqReadAttributes(ctx, session, public,
			pkcs11.CKA_KEY_TYPE, pkcs11.CKA_EC_PARAMS, pkcs11.CKA_EC_POINT,
			pkcs11.CKA_TOKEN, pkcs11.CKA_VERIFY)
		if err != nil || !bytes.Equal(attributes[pkcs11.CKA_EC_PARAMS], curveDER) ||
			!bytes.Equal(attributes[pkcs11.CKA_TOKEN], []byte{1}) ||
			!bytes.Equal(attributes[pkcs11.CKA_VERIFY], []byte{1}) ||
			!bytes.Equal(attributes[pkcs11.CKA_KEY_TYPE],
				pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, pkcs11.CKK_EC).Value) {
			return errors.New("PKCS #11 EC public key attributes mismatch")
		}
		var point []byte
		rest, err := asn1.Unmarshal(attributes[pkcs11.CKA_EC_POINT], &point)
		if err != nil || len(rest) != 0 || len(point) == 0 || point[0] != 4 {
			return errors.New("invalid PKCS #11 EC public point")
		}
		x, y := elliptic.Unmarshal(curve, point)
		if x == nil || y == nil || x.Cmp(expected.X) != 0 || y.Cmp(expected.Y) != 0 {
			return errors.New("PKCS #11 EC public key mismatch")
		}
		return nil
	})
	return err
}
