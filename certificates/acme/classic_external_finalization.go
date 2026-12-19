// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package acme

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/wire"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"
)

// ClassicExternalFinalizationIntent binds one native CAS operation to the
// original signed CSR and to a snapshot of the authority's trusted roots.
// A remote CAS chooses the certificate serial and direct issuer later.
type ClassicExternalFinalizationIntent struct {
	OrderID       string
	AccountID     string
	ProvisionerID string
	OperationID   string
	CSRDER        []byte
	TrustedRoots  [][]byte
}

// ClassicExternalSignedResult contains only the provider's exact response.
// The store derives and verifies the observed serial and issuer fingerprint.
type ClassicExternalSignedResult struct {
	OrderID             string
	AccountID           string
	ProvisionerID       string
	OperationID         string
	CSRHash             [32]byte
	IntentDigest        [32]byte
	ChainDER            [][]byte
	CertificateDataJSON []byte
}

// ClassicExternalRecoveredResult is the verified durable result used for
// read-only recovery and publication, without a second provider invocation.
type ClassicExternalRecoveredResult struct {
	ClassicExternalSignedResult
	CSRDER            []byte
	TrustedRoots      [][]byte
	Serial            string
	IssuerFingerprint [32]byte
}

// ErrClassicExternalSigningDenied is returned only for a proved refusal
// before the one-use provider claim, never for timeout or storage uncertainty.
var ErrClassicExternalSigningDenied = errors.New("external signing precondition denied")

// InspectClassicExternalResult validates the signed request, exact provider
// chain and pinned trust roots. Verification uses the certificate validity
// midpoint so historical recovery does not fail merely because time passed.
func InspectClassicExternalResult(result ClassicExternalRecoveredResult) (
	string, [32]byte, error,
) {
	var empty [32]byte
	if result.OrderID == "" || len(result.OrderID) > 255 ||
		result.AccountID == "" || len(result.AccountID) > 255 ||
		result.ProvisionerID == "" || len(result.ProvisionerID) > 255 ||
		result.OperationID == "" || len(result.OperationID) > 64 ||
		result.CSRHash == empty || result.IntentDigest == empty ||
		ValidateClassicSQLCertificateData(result.CertificateDataJSON,
			result.ProvisionerID) != nil ||
		len(result.CSRDER) == 0 || len(result.CSRDER) > maxClassicSQLCSRDERBytes ||
		sha256.Sum256(result.CSRDER) != result.CSRHash ||
		len(result.TrustedRoots) == 0 || len(result.TrustedRoots) > 16 ||
		composite.CheckTransportChain(result.ChainDER) != nil {
		return "", empty, errors.New("invalid external finalization identity")
	}
	csr, err := x509.ParseCertificateRequest(result.CSRDER)
	if err != nil || csr.CheckSignature() != nil {
		return "", empty, errors.New("invalid external signed CSR")
	}
	chain := make([]*x509.Certificate, 0, len(result.ChainDER))
	for _, der := range result.ChainDER {
		certificate, parseErr := x509.ParseCertificate(der)
		if parseErr != nil || !bytes.Equal(certificate.Raw, der) {
			return "", empty, errors.New("invalid external certificate DER")
		}
		chain = append(chain, certificate)
	}
	leaf := chain[0]
	if leaf.SerialNumber == nil || leaf.SerialNumber.Sign() <= 0 ||
		leaf.SerialNumber.BitLen() > 159 ||
		!bytes.Equal(leaf.RawSubjectPublicKeyInfo,
			csr.RawSubjectPublicKeyInfo) ||
		!leaf.NotBefore.Before(leaf.NotAfter) {
		return "", empty, errors.New("external leaf differs from CSR")
	}
	for index := 0; index+1 < len(chain); index++ {
		if chain[index].CheckSignatureFrom(chain[index+1]) != nil {
			return "", empty, errors.New("external chain signature differs")
		}
	}
	roots := x509.NewCertPool()
	rootBytes := 0
	for _, der := range result.TrustedRoots {
		rootBytes += len(der)
		if len(der) == 0 || len(der) > 64<<10 ||
			rootBytes > 512<<10 {
			return "", empty, errors.New("external trusted roots exceed limit")
		}
		root, parseErr := x509.ParseCertificate(der)
		if parseErr != nil || !bytes.Equal(root.Raw, der) ||
			!root.IsCA || root.CheckSignatureFrom(root) != nil {
			return "", empty, errors.New("invalid external trust root")
		}
		roots.AddCert(root)
	}
	intermediates := x509.NewCertPool()
	for _, certificate := range chain[1:] {
		intermediates.AddCert(certificate)
	}
	midpoint := leaf.NotBefore.Add(leaf.NotAfter.Sub(leaf.NotBefore) / 2)
	verified, err := leaf.Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: intermediates,
		CurrentTime: midpoint,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil || len(verified) == 0 {
		return "", empty, errors.New("external chain is not anchored")
	}
	for _, path := range verified {
		if len(path) < 2 ||
			(len(path) != len(chain) && len(path) != len(chain)+1) {
			continue
		}
		matched := true
		for index, certificate := range chain {
			if !bytes.Equal(certificate.Raw, path[index].Raw) {
				matched = false
				break
			}
		}
		if matched {
			return leaf.SerialNumber.String(),
				sha256.Sum256(path[1].Raw), nil
		}
	}
	return "", empty, errors.New("external response chain differs from trusted path")
}

// ValidateClassicExternalIssuedOrder checks the provider's leaf against the
// immutable ACME identifiers, CSR and validity requested for this order.
func ValidateClassicExternalIssuedOrder(order *Order,
	result ClassicExternalRecoveredResult,
) error {
	if order == nil {
		return errors.New("external order is absent")
	}
	serial, issuer, err := InspectClassicExternalResult(result)
	if err != nil || serial != result.Serial ||
		issuer != result.IssuerFingerprint {
		return errors.New("external result identity differs")
	}
	leaf, err := x509.ParseCertificate(result.ChainDER[0])
	if err != nil {
		return err
	}
	csr, err := x509.ParseCertificateRequest(result.CSRDER)
	if err != nil {
		return err
	}
	if !order.NotBefore.IsZero() &&
		leaf.NotBefore.Before(order.NotBefore.Add(-time.Second)) ||
		!order.NotAfter.IsZero() &&
			leaf.NotAfter.After(order.NotAfter.Add(time.Second)) {
		return errors.New("external leaf validity differs from order")
	}
	permanentIdentifier := ""
	for _, identifier := range order.Identifiers {
		if identifier.Type == PermanentIdentifier {
			if permanentIdentifier != "" || len(order.Identifiers) != 1 {
				return errors.New("invalid external permanent identifier order")
			}
			permanentIdentifier = identifier.Value
		}
	}
	otherNames, err := validateClassicSQLGeneralNames(leaf,
		permanentIdentifier != "")
	if err != nil {
		return err
	}
	parsedSANs, err := x509util.ParseSubjectAlternativeNames(leaf)
	if err != nil || len(parsedSANs.EmailAddresses) != 0 ||
		len(parsedSANs.HardwareModuleNames) != 0 ||
		parsedSANs.TPMHardwareDetails != (x509util.TPMHardwareDetails{}) ||
		otherNames != len(parsedSANs.PermanentIdentifiers) {
		return errors.New("external leaf has unauthorized SAN")
	}
	if permanentIdentifier != "" {
		if otherNames != 1 ||
			parsedSANs.PermanentIdentifiers[0].Identifier != permanentIdentifier ||
			len(parsedSANs.PermanentIdentifiers[0].Assigner) != 0 ||
			len(parsedSANs.DNSNames) != 0 ||
			len(parsedSANs.IPAddresses) != 0 ||
			len(parsedSANs.URIs) != 0 ||
			leaf.Subject.CommonName != csr.Subject.CommonName ||
			leaf.Subject.CommonName != "" &&
				leaf.Subject.CommonName != permanentIdentifier {
			return errors.New("external permanent identifier differs")
		}
		return nil
	}
	requested, err := order.sans(canonicalize(csr))
	if err != nil || otherNames != 0 {
		return errors.New("external CSR identifiers differ from order")
	}
	var expectedDNS, expectedIP, expectedURI []string
	for _, name := range requested {
		switch name.Type {
		case x509util.DNSType:
			expectedDNS = append(expectedDNS, strings.ToLower(name.Value))
		case x509util.IPType:
			ip := net.ParseIP(name.Value)
			if ip == nil {
				return errors.New("invalid external order IP")
			}
			expectedIP = append(expectedIP, ip.String())
		case x509util.URIType:
			expectedURI = append(expectedURI, name.Value)
		default:
			return errors.New("unsupported external order SAN")
		}
	}
	actualDNS := make([]string, len(parsedSANs.DNSNames))
	for index, name := range parsedSANs.DNSNames {
		actualDNS[index] = strings.ToLower(name)
	}
	actualIP := make([]string, len(parsedSANs.IPAddresses))
	for index, ip := range parsedSANs.IPAddresses {
		actualIP[index] = ip.String()
	}
	actualURI := make([]string, len(parsedSANs.URIs))
	for index, uri := range parsedSANs.URIs {
		actualURI[index] = uri.String()
	}
	for _, values := range [][]string{
		expectedDNS, expectedIP, expectedURI,
		actualDNS, actualIP, actualURI,
	} {
		slices.Sort(values)
	}
	if !slices.Equal(expectedDNS, actualDNS) ||
		!slices.Equal(expectedIP, actualIP) ||
		!slices.Equal(expectedURI, actualURI) {
		return errors.New("external leaf SANs differ from order")
	}
	if order.containsWireIdentifiers() {
		expectedName := ""
		for _, identifier := range order.Identifiers {
			if identifier.Type == WireUser {
				user, parseErr := wire.ParseUserID(identifier.Value)
				if parseErr != nil || expectedName != "" {
					return errors.New("invalid external Wire user")
				}
				expectedName = user.Name
			}
		}
		if expectedName == "" || leaf.Subject.CommonName != expectedName {
			return errors.New("external Wire subject differs from order")
		}
	} else if leaf.Subject.CommonName != "" &&
		!slices.Contains(expectedDNS,
			strings.ToLower(leaf.Subject.CommonName)) &&
		!slices.Contains(expectedIP, leaf.Subject.CommonName) {
		return errors.New("external leaf common name differs from order")
	}
	return nil
}

// ValidClassicExternalSerial applies the X.509 positive twenty-octet bound
// without constraining a provider to Bigfoot's locally reserved serial range.
func ValidClassicExternalSerial(serial string) bool {
	parsed, ok := new(big.Int).SetString(serial, 10)
	return ok && parsed.Sign() > 0 && parsed.BitLen() <= 159 &&
		parsed.String() == serial
}
