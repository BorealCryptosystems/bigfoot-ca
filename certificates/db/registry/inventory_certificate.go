// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
)

// InventoryCertificate contains public cryptographic dependencies only.
// Names, addresses, complete DER and key-provider references are omitted.
// SignatureOID describes the certificate signature, not the subject key or
// a TLS CertificateVerify. Components are canonical material identities in
// wire order; they are not independently usable key grants.
type InventoryCertificate struct {
	Fingerprint         Digest
	Serial              string
	IsCA                bool
	Key                 Digest
	KeyOID              string
	KeyParameters       []byte
	Components          []Digest
	SignatureOID        string
	SignatureParameters []byte
	NotBefore           time.Time
	NotAfter            time.Time
}

func inventoryCertificate(der []byte) (InventoryCertificate, error) {
	if len(der) == 0 || len(der) > maxDER {
		return InventoryCertificate{}, ErrStore
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil || cert.SerialNumber == nil {
		return InventoryCertificate{}, ErrStore
	}
	key, err := identity.ParseSPKI(cert.RawSubjectPublicKeyInfo)
	if err != nil {
		return InventoryCertificate{}, ErrStore
	}
	var wire struct {
		TBS       asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}
	rest, err := asn1.Unmarshal(der, &wire)
	if err != nil || len(rest) != 0 || len(wire.Algorithm.Algorithm) == 0 {
		return InventoryCertificate{}, ErrStore
	}
	out := InventoryCertificate{
		Fingerprint: sha256.Sum256(der), Serial: cert.SerialNumber.String(), IsCA: cert.IsCA,
		Key: key.Digest(), KeyOID: key.AlgorithmOID(), KeyParameters: key.ParametersDER(),
		SignatureOID: wire.Algorithm.Algorithm.String(), SignatureParameters: wire.Algorithm.Parameters.FullBytes,
		NotBefore: cert.NotBefore, NotAfter: cert.NotAfter,
	}
	for _, component := range key.Components() {
		out.Components = append(out.Components, component.Digest())
	}
	return out, nil
}
