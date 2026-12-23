package certificate

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"

	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

// readCertificateInput preserves the inherited classical reader when a
// file exceeds the composite bound. A valid composite first object fits
// within the bounded prefix, so oversized composite input is refused there.
func readCertificateInput(name string, maxBytes int64) ([]byte, error) {
	return utils.ReadFileWithCompositeLimit(name, maxBytes, func(prefix []byte) bool {
		return classifyCertificateInput(prefix) == "composite"
	})
}

func readCertificateInputWithSLHLimit(name string, compositeMax, slhMax int64) ([]byte, error) {
	return utils.ReadFileWithProfileLimits(name, compositeMax, slhMax,
		classifyCertificateBundleInput)
}

func classifyCertificateInput(prefix []byte) string {
	prefix = utils.StripBOMPrefix(prefix)
	block, _ := pem.Decode(prefix)
	if block == nil {
		return ""
	}
	return classifyCertificateBlock(block)
}

func classifyCertificateBlock(block *pem.Block) string {
	switch block.Type {
	case "CERTIFICATE":
		if certificateHasSLH(block.Bytes) {
			return "slh"
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return ""
		}
		_, selected, _ := compositeProfileOID(cert.RawSubjectPublicKeyInfo)
		if selected || kemSubject(cert.RawSubjectPublicKeyInfo) || composite.HasRFC10073CertificateSignature(cert.Raw) {
			return "composite"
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

// The first certificate can be classical while a later issuer is SLH.
// Inspect every complete PEM object in the bounded probe before reading
// the rest of a selected PQC input.
func classifyCertificateBundleInput(prefix []byte) string {
	prefix = utils.StripBOMPrefix(prefix)
	for len(prefix) > 0 {
		block, rest := pem.Decode(prefix)
		if block == nil {
			return ""
		}
		if kind := classifyCertificateBlock(block); kind != "" {
			return kind
		}
		prefix = rest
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
