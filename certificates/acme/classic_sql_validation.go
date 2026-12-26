// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package acme

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"math/big"

	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/serialpolicy"
)

const maxClassicSQLCSRDERBytes = 1 << 20
const maxClassicSQLCertificateDataBytes = 4096

type classicSQLCertificateData struct {
	Provisioner *struct {
		ID   string `json:"id"`
		Name string `json:"name"`
		Type string `json:"type"`
	} `json:"provisioner,omitempty"`
	RaInfo *struct {
		AuthorityID     string `json:"authorityId,omitempty"`
		EndpointID      string `json:"endpointId,omitempty"`
		ProvisionerID   string `json:"provisionerId,omitempty"`
		ProvisionerType string `json:"provisionerType,omitempty"`
		ProvisionerName string `json:"provisionerName,omitempty"`
	} `json:"ra,omitempty"`
}

// ValidateClassicSQLCertificateData checks the exact durable CA attribution
// snapshot without depending on the CA database package.
func ValidateClassicSQLCertificateData(raw []byte, provisionerID string) error {
	if len(raw) == 0 || len(raw) > maxClassicSQLCertificateDataBytes {
		return errors.New("classic SQL certificate attribution exceeds its bound")
	}
	var data classicSQLCertificateData
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&data) != nil || decoder.Decode(new(any)) != io.EOF ||
		data.Provisioner == nil || data.Provisioner.ID != provisionerID ||
		data.Provisioner.Name == "" || data.Provisioner.Type == "" ||
		len(data.Provisioner.Name) > 255 || len(data.Provisioner.Type) > 255 {
		return errors.New("classic SQL certificate attribution is invalid")
	}
	canonical, err := json.Marshal(data)
	if err != nil || !bytes.Equal(raw, canonical) {
		return errors.New("classic SQL certificate attribution is noncanonical")
	}
	return nil
}

// ValidClassicSQLSerial reports whether the decimal serial belongs to the
// globally reserved positive interval [2^128, 2^129).
func ValidClassicSQLSerial(serial string) bool {
	if len(serial) == 0 || len(serial) > 39 {
		return false
	}
	parsed, ok := new(big.Int).SetString(serial, 10)
	if !ok || parsed.Sign() <= 0 || parsed.String() != serial {
		return false
	}
	return serialpolicy.ReservedClassicSQL(parsed)
}

// ValidateClassicSQLRecoveredResult checks the complete signed bundle against
// its original signed CSR and immutable issuer/serial binding. It is pure and
// does not establish revocation, account policy, or persistence of the CA
// store; the caller must check those independently before ACME publication.
func ValidateClassicSQLRecoveredResult(result ClassicSQLRecoveredResult) error {
	if result.OrderID == "" || len(result.OrderID) > 255 ||
		result.AccountID == "" || len(result.AccountID) > 255 ||
		result.ProvisionerID == "" || len(result.ProvisionerID) > 255 ||
		result.CSR == nil || result.CSRHash == [32]byte{} ||
		result.IssuerFingerprint == [32]byte{} ||
		result.IntentDigest == [32]byte{} ||
		ValidateClassicSQLCertificateData(result.CertificateDataJSON,
			result.ProvisionerID) != nil ||
		!ValidClassicSQLSerial(result.Serial) {
		return errors.New("invalid classic SQL recovery identity")
	}
	csrDER := result.CSR.RawDER()
	if len(csrDER) == 0 || len(csrDER) > maxClassicSQLCSRDERBytes ||
		sha256.Sum256(csrDER) != result.CSRHash {
		return errors.New("classic SQL recovery CSR differs from intent")
	}
	if len(result.ChainDER) < 2 ||
		composite.CheckTransportChain(result.ChainDER) != nil ||
		sha256.Sum256(result.ChainDER[1]) != result.IssuerFingerprint {
		return errors.New("classic SQL recovery chain differs from issuer")
	}
	leaf, err := x509.ParseCertificate(result.ChainDER[0])
	if err != nil || leaf.SerialNumber == nil ||
		leaf.SerialNumber.String() != result.Serial {
		return errors.New("classic SQL recovery leaf serial differs")
	}
	switch csr := result.CSR.(type) {
	case ClassicX509CSR:
		request, err := x509.ParseCertificateRequest(csr.DER)
		if err != nil || request.CheckSignature() != nil ||
			!bytes.Equal(leaf.RawSubjectPublicKeyInfo,
				request.RawSubjectPublicKeyInfo) {
			return errors.New("classic SQL recovery X.509 CSR or SPKI differs")
		}
		for index := 0; index+1 < len(result.ChainDER); index++ {
			child, childErr := x509.ParseCertificate(result.ChainDER[index])
			issuer, issuerErr := x509.ParseCertificate(result.ChainDER[index+1])
			if childErr != nil || issuerErr != nil ||
				child.CheckSignatureFrom(issuer) != nil {
				return errors.New("classic SQL recovery X.509 chain signature differs")
			}
		}
	case RoutedSignatureCSR:
		limits := composite.DERLimits{MaxBytes: composite.MaxTransportChainDERBytes, MaxDepth: 32, MaxElements: 10000}
		parsed, err := composite.ParseMixedCertificate(leaf.Raw, limits)
		if err != nil {
			return errors.New("routed recovery certificate is invalid")
		}
		request, err := classicSQLRequestedCSR(result)
		if err != nil || len(request.RawSubjectPublicKeyInfo) == 0 ||
			!bytes.Equal(request.RawSubjectPublicKeyInfo, parsed.RawSubjectPublicKeyInfo) {
			return errors.New("routed recovery subject differs")
		}
		for i := 0; i+1 < len(result.ChainDER); i++ {
			if err := composite.CheckMixedIssuer(result.ChainDER[i], result.ChainDER[i+1], limits); err != nil {
				return errors.New("routed recovery issuer mismatch")
			}
		}
	case ClassicMixedCSR:
		limits := composite.DERLimits{MaxBytes: composite.MaxTransportChainDERBytes, MaxDepth: 32, MaxElements: 10000}
		if _, err := casapi.ParseMixedCertificate(leaf.Raw, limits); err != nil {
			return errors.New("mixed recovery has incompatible roles")
		}
		request, err := classicSQLRequestedCSR(result)
		if err != nil || len(request.RawSubjectPublicKeyInfo) == 0 || !bytes.Equal(request.RawSubjectPublicKeyInfo, leaf.RawSubjectPublicKeyInfo) {
			return errors.New("mixed recovery subject differs")
		}
		for i := 0; i+1 < len(result.ChainDER); i++ {
			if err := composite.CheckMixedIssuer(result.ChainDER[i], result.ChainDER[i+1], limits); err != nil {
				return errors.New("mixed recovery issuer mismatch")
			}
		}
	case ClassicCompositeCSR:
		limits := composite.DERLimits{
			MaxBytes:    composite.MaxTransportChainDERBytes,
			MaxDepth:    32,
			MaxElements: 10000,
		}
		request, err := casapi.ParseCompositeRequest(csr.DER,
			csr.Profile, limits)
		if err != nil {
			return errors.New("classic SQL recovery composite CSR is invalid")
		}
		parsed, err := request.Composite()
		if err != nil {
			return errors.New("classic SQL recovery composite CSR changed")
		}
		metadata, err := parsed.Metadata()
		if err != nil || !bytes.Equal(leaf.RawSubjectPublicKeyInfo,
			metadata.RawSubjectPublicKeyInfo) {
			return errors.New("classic SQL recovery composite SPKI differs")
		}
		if _, err := composite.ParseCertificate(leaf.Raw, limits); err != nil {
			return errors.New("invalid composite recovery leaf")
		}
		for i := 0; i+1 < len(result.ChainDER); i++ {
			if err := composite.CheckMixedIssuer(result.ChainDER[i], result.ChainDER[i+1], limits); err != nil {
				return errors.New("classic SQL recovery composite chain signature differs")
			}
		}
	default:
		return errors.New("classic SQL recovery CSR variant is unsupported")
	}
	return nil
}
