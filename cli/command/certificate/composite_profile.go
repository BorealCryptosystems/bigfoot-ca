package certificate

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

// A conventional-only input retains its existing reader. For mixed chains
// both profile ceilings apply, including to the complete PEM bundle.

func readCertificateInputWithSLHLimit(name string, compositeMax, slhMax int64) ([]byte, error) {
	classify := func(prefix []byte) string {
		return boundedCertificateKind(prefix, compositeMax, slhMax)
	}
	data, err := utils.ReadFileWithProfileLimits(name, compositeMax, slhMax, classify)
	if err != nil {
		return nil, err
	}
	// A later issuer can introduce another profile outside the first probe.
	// Its stricter limit applies to the complete PEM bundle as well.
	if int64(len(data)) > min(compositeMax, slhMax) {
		kind := classify(data)
		if kind == "composite" && int64(len(data)) > compositeMax || kind == "slh" && int64(len(data)) > slhMax {
			return nil, errors.New("certificate bundle exceeds the configured input limit")
		}
	}
	return data, nil
}

func classifyCertificateBlock(block *pem.Block) string {
	switch block.Type {
	case "CERTIFICATE":
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return ""
		}
		if certificateHasComposite(cert) || kemSubject(cert.RawSubjectPublicKeyInfo) {
			return "composite"
		}
		if certificateHasSLH(block.Bytes) {
			return "slh"
		}
	case "CERTIFICATE REQUEST":
		csr, err := x509.ParseCertificateRequest(block.Bytes)
		if err != nil {
			return ""
		}
		if slhSPKI(csr.RawSubjectPublicKeyInfo) || hasRFC9909RequestSignature(csr.Raw) {
			return "slh"
		}
		_, selected, _ := compositeProfileOID(csr.RawSubjectPublicKeyInfo)
		if selected || hasRFC10073RequestSignature(csr.Raw) {
			return "composite"
		}
	}
	return ""
}

func certificateHasComposite(cert *x509.Certificate) bool {
	if cert == nil {
		return false
	}
	_, selected, _ := compositeProfileOID(cert.RawSubjectPublicKeyInfo)
	return selected || composite.HasRFC10073CertificateSignature(cert.Raw)
}

// The first certificate can be classical while a later issuer is SLH.
// Inspect every complete PEM object in the bounded probe before reading
// the rest of a selected PQC input.
func boundedCertificateKind(prefix []byte, compositeMax, slhMax int64) string {
	prefix = utils.StripBOMPrefix(prefix)
	var combined, slh bool
	for len(prefix) > 0 {
		block, rest := pem.Decode(prefix)
		if block == nil {
			break
		}
		switch classifyCertificateBlock(block) {
		case "composite":
			combined = true
			slh = slh || block.Type == "CERTIFICATE" && certificateHasSLH(block.Bytes)
		case "slh":
			slh = true
		}
		if combined && compositeMax <= slhMax {
			return "composite"
		}
		if slh && slhMax <= compositeMax {
			return "slh"
		}
		prefix = rest
	}
	if combined {
		return "composite"
	}
	if slh {
		return "slh"
	}
	return ""
}

func slhSPKI(spkiDER []byte) bool {
	var envelope struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	rest, err := asn1.Unmarshal(spkiDER, &envelope)
	return err == nil && len(rest) == 0 && hasRFC9909OID(envelope.Algorithm.Algorithm)
}

func hasRFC9909RequestSignature(raw []byte) bool {
	var request struct {
		TBS       asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}
	rest, err := asn1.Unmarshal(raw, &request)
	return err == nil && len(rest) == 0 && hasRFC9909OID(request.Algorithm.Algorithm)
}

// A CSR with a classical subject key and an RFC 10073 signature must not
// enter the inherited classical inspection path.
func hasRFC10073RequestSignature(raw []byte) bool {
	var request struct {
		TBS       asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}
	rest, err := asn1.Unmarshal(raw, &request)
	return err == nil && len(rest) == 0 &&
		composite.IsRFC10073OID(request.Algorithm.Algorithm)
}

// compositeProfileOID classifies RFC 10073 key OIDs. Unsupported profiles
// remain selected so callers refuse them instead of using the classic path.
func compositeProfileOID(spki []byte) (composite.Profile, bool, error) {
	var envelope struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	rest, err := asn1.Unmarshal(spki, &envelope)
	if err != nil || len(rest) != 0 {
		return 0, false, nil
	}
	profile, err := composite.ProfileFromOID(envelope.Algorithm.Algorithm)
	if err != nil {
		if composite.IsRFC10073OID(envelope.Algorithm.Algorithm) {
			return 0, true, composite.ErrProfile
		}
		return 0, false, nil
	}
	if len(envelope.Algorithm.Parameters.FullBytes) != 0 {
		return profile, true, composite.ErrDER
	}
	return profile, true, nil
}
