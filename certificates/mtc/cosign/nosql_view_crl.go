// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package cosign

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"

	"github.com/smallstep/nosql/database"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
)

func noSQLCRLKey(id [32]byte) []byte {
	key := make([]byte, 33)
	key[0] = 'r'
	copy(key[1:], id[:])
	return key
}

// SignDirectCRL uses the local CA key only for an unscoped direct CRL.
func (v *NoSQLView) SignDirectCRL(issuer *x509.Certificate,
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

func (v *NoSQLView) readDirectCRL(claim effect.Claim,
	issuer *x509.Certificate, list *x509.RevocationList,
	maxBytes int,
) ([]byte, []byte, bool, bool, error) {
	local, _, found, err := v.readLocalEffectID(claim.ID)
	if err != nil {
		return nil, nil, false, false, err
	}
	if !found {
		_, orphan, readErr := v.read(noSQLCRLKey(claim.ID), maxBytes)
		if readErr != nil || orphan {
			return nil, nil, false, false,
				errors.Join(readErr, ErrView)
		}
		return nil, nil, false, false, nil
	}
	if local.Claim != claim {
		return nil, nil, true, false, effect.ErrConflict
	}
	der, hasDER, err := v.read(noSQLCRLKey(claim.ID), maxBytes)
	if err != nil {
		return nil, nil, true, false, err
	}
	if local.Phase != "complete" {
		if hasDER {
			return nil, nil, true, false, ErrView
		}
		return nil, nil, true, false, effect.ErrUnresolved
	}
	if !hasDER || exactDirectCRL(der, issuer, list, maxBytes) != nil {
		return nil, nil, true, false, ErrView
	}
	want, err := json.Marshal(directCRLResult{
		Version: 1, Number: list.Number.String(),
		DERHash: sha256.Sum256(der), Length: len(der),
	})
	if err != nil || !bytes.Equal(want, local.Result) {
		return nil, nil, true, false, ErrView
	}
	return der, want, true, true, nil
}

func (v *NoSQLView) commitDirectCRL(claim effect.Claim,
	der, result []byte, issuer *x509.Certificate,
	list *x509.RevocationList, maxBytes int,
) error {
	pendingWire, err := encodeNoSQLViewEffect(noSQLViewEffect{
		Version: 1, Claim: claim, Phase: "pending",
	})
	if err != nil {
		return err
	}
	completeWire, err := encodeNoSQLViewEffect(noSQLViewEffect{
		Version: 1, Claim: claim, Phase: "complete",
		Result: bytes.Clone(result),
	})
	if err != nil {
		return err
	}
	tx := new(database.Tx)
	tx.Cmp(noSQLViewTable, noSQLViewEffectKey(claim.ID), pendingWire)
	tx.Cmp(noSQLViewTable, noSQLCRLKey(claim.ID), nil)
	tx.Set(noSQLViewTable, noSQLViewEffectKey(claim.ID), completeWire)
	tx.Set(noSQLViewTable, noSQLCRLKey(claim.ID), bytes.Clone(der))
	if err := v.db.Update(tx); err != nil {
		storedDER, storedResult, found, complete, readErr :=
			v.readDirectCRL(claim, issuer, list, maxBytes)
		if readErr == nil && found && complete &&
			bytes.Equal(storedDER, der) &&
			bytes.Equal(storedResult, result) {
			return nil
		}
		return errors.Join(err, readErr, effect.ErrUnresolved)
	}
	return nil
}

// SignDirectCRLFenced signs a validated direct CRL once. SQL claim and local
// pending intent precede HSM use; DER and local result commit atomically.
func (v *NoSQLView) SignDirectCRLFenced(effects effect.Claimer,
	issuer *x509.Certificate, list *x509.RevocationList,
	maxBytes, maxEntries int,
) ([]byte, error) {
	if v == nil || v.db == nil || v.signer == nil || !v.fenced ||
		nilNoSQLViewStore(effects) || effects.Generation() == 0 ||
		issuer == nil || list == nil || list.Number == nil ||
		maxBytes <= 0 || maxBytes > database.MaxBoundedGetValueBytes {
		return nil, ErrView
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	claim, err := makeDirectCRLClaim(v.origin, v.signer,
		effects.Generation(), issuer, list, maxBytes, maxEntries)
	if err != nil {
		return nil, err
	}
	if err := preflightDirectCRLSize(issuer,
		len(list.RevokedCertificateEntries), maxBytes); err != nil {
		return nil, err
	}
	reader, ok := effects.(interface {
		CompletedEffect([32]byte) (effect.Claim, []byte, error)
	})
	if !ok {
		return nil, effect.ErrInvalid
	}
	historical, historicalResult, historicalErr :=
		reader.CompletedEffect(claim.ID)
	if historicalErr == nil {
		if historical.ID != claim.ID || historical.Kind != claim.Kind ||
			historical.Digest != claim.Digest {
			return nil, effect.ErrConflict
		}
		der, localResult, _, complete, err := v.readDirectCRL(
			historical, issuer, list, maxBytes)
		if err != nil || !complete ||
			!bytes.Equal(localResult, historicalResult) {
			return nil, errors.Join(err, effect.ErrConflict)
		}
		return der, nil
	}
	stored, complete, resultErr := effects.Result(claim)
	der, localResult, localFound, localComplete, localErr :=
		v.readDirectCRL(claim, issuer, list, maxBytes)
	if localErr != nil &&
		(!errors.Is(localErr, effect.ErrUnresolved) || !localFound) {
		return nil, localErr
	}
	if complete {
		if resultErr != nil || !localComplete ||
			!bytes.Equal(stored, localResult) {
			return nil, effect.ErrConflict
		}
		return der, nil
	}
	if resultErr == nil {
		if !localComplete {
			return nil, effect.ErrUnresolved
		}
		if err := effects.Complete(claim, localResult); err != nil {
			return nil, err
		}
		return der, nil
	}
	if localFound {
		return nil, effect.ErrUnresolved
	}
	if err := effects.Claim(claim); err != nil {
		return nil, errors.Join(resultErr, err)
	}
	if err := v.beginLocalEffect(claim); err != nil {
		return nil, err
	}
	der, err = x509.CreateRevocationList(rand.Reader, list, issuer,
		v.signer.private)
	if err != nil || exactDirectCRL(der, issuer, list, maxBytes) != nil {
		return nil, errors.Join(err, ErrView)
	}
	result, err := json.Marshal(directCRLResult{
		Version: 1, Number: list.Number.String(),
		DERHash: sha256.Sum256(der), Length: len(der),
	})
	if err != nil {
		return nil, err
	}
	if err := v.commitDirectCRL(claim, der, result,
		issuer, list, maxBytes); err != nil {
		return nil, err
	}
	if err := effects.Complete(claim, result); err != nil {
		return nil, err
	}
	return der, nil
}
