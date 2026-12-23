//go:build go1.27

package certificate

import (
	"bytes"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"

	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

var inspectCompositeDERLimits = composite.DERLimits{
	MaxBytes:    int(utils.CompositeDERMaxBytes),
	MaxDepth:    32,
	MaxElements: 10000,
}

type compositeInspection struct {
	Subject        string `json:"subject"`
	Issuer         string `json:"issuer,omitempty"`
	SerialNumber   string `json:"serial_number,omitempty"`
	NotBefore      string `json:"not_before,omitempty"`
	NotAfter       string `json:"not_after,omitempty"`
	SubjectKeyInfo struct {
		KeyAlgorithm inspectedAlgorithm `json:"key_algorithm"`
	} `json:"subject_key_info"`
	SignatureAlgorithm inspectedAlgorithm `json:"signature_algorithm"`
}

func compositeProfileFromSPKI(spki []byte, maxBytes int64) (composite.Profile, bool, error) {
	profile, selected, err := compositeProfileOID(spki)
	if !selected || err != nil {
		return profile, selected, err
	}
	parsed, err := composite.ParseSubjectPublicKeyInfo(spki, utils.CompositeDERLimits(maxBytes))
	if err != nil || parsed.Profile() != profile {
		return profile, true, composite.ErrDER
	}
	return profile, true, nil
}

func compositeAlgorithm(profile composite.Profile) (inspectedAlgorithm, error) {
	name, err := profile.Name()
	if err != nil {
		return inspectedAlgorithm{}, err
	}
	oid, err := profile.OID()
	if err != nil {
		return inspectedAlgorithm{}, err
	}
	return inspectedAlgorithm{Name: name, OID: oid.String()}, nil
}

func compositeCertificateInspection(cert *x509.Certificate, maxBytes int64) (bool, any, error) {
	if cert == nil {
		return false, nil, nil
	}
	if kemSubject(cert.RawSubjectPublicKeyInfo) {
		value, err := inspectKEMCertificate(cert, maxBytes)
		return true, value, err
	}
	profile, selected, err := compositeProfileFromSPKI(cert.RawSubjectPublicKeyInfo, maxBytes)
	if err != nil {
		return true, nil, fmt.Errorf("invalid composite subject key: %w", err)
	}
	if !selected && !composite.HasRFC10073CertificateSignature(cert.Raw) {
		return false, nil, nil
	}
	limits := utils.CompositeDERLimits(maxBytes)
	parsed, err := composite.ParseMixedCertificate(cert.Raw, limits)
	if err != nil || !bytes.Equal(parsed.RawSubjectPublicKeyInfo, cert.RawSubjectPublicKeyInfo) {
		return true, nil, composite.ErrProfile
	}
	cert = parsed
	var keyAlgorithm, signatureAlgorithm inspectedAlgorithm
	if selected {
		keyAlgorithm, err = compositeAlgorithm(profile)
	} else if key, ok := parsed.PublicKey.(*mldsa.PublicKey); ok {
		keyAlgorithm, err = inspectedMLDSA(key.Parameters().String())
	} else {
		info, e := slhSPKIAlgorithm(parsed.RawSubjectPublicKeyInfo)
		if e != nil {
			return true, nil, e
		}
		keyAlgorithm = inspectedAlgorithm(info)
		if parsed.PublicKeyAlgorithm != x509.UnknownPublicKeyAlgorithm {
			keyAlgorithm.Name = parsed.PublicKeyAlgorithm.String()
		}
	}
	if err != nil {
		return true, nil, err
	}
	if composite.HasRFC10073CertificateSignature(cert.Raw) {
		p, e := composite.CertificateSignatureProfile(cert.Raw, limits)
		if e != nil {
			return true, nil, e
		}
		signatureAlgorithm, err = compositeAlgorithm(p)
	} else {
		info, e := slhSignedAlgorithm(cert.Raw)
		if e != nil {
			return true, nil, e
		}
		signatureAlgorithm = inspectedAlgorithm(info)
		if cert.SignatureAlgorithm != x509.UnknownSignatureAlgorithm {
			signatureAlgorithm.Name = cert.SignatureAlgorithm.String()
		}
	}
	if err != nil {
		return true, nil, err
	}
	value := compositeInspection{
		Subject:            cert.Subject.String(),
		Issuer:             cert.Issuer.String(),
		SerialNumber:       cert.SerialNumber.String(),
		NotBefore:          cert.NotBefore.UTC().Format("2006-01-02T15:04:05Z"),
		NotAfter:           cert.NotAfter.UTC().Format("2006-01-02T15:04:05Z"),
		SignatureAlgorithm: signatureAlgorithm,
	}
	value.SubjectKeyInfo.KeyAlgorithm = keyAlgorithm
	return true, value, nil
}

func inspectCompositeCertificate(w io.Writer, cert *x509.Certificate, format string, short bool, maxBytes int64) (bool, error) {
	if format != "text" {
		return false, nil
	}
	handled, raw, err := compositeCertificateInspection(cert, maxBytes)
	if !handled || err != nil {
		return handled, err
	}
	value := raw.(compositeInspection)
	if short {
		_, err = fmt.Fprintf(w, "%s (subject key: %s; signature: %s)\n",
			value.Subject, value.SubjectKeyInfo.KeyAlgorithm.Name, value.SignatureAlgorithm.Name)
	} else {
		_, err = fmt.Fprintf(w,
			"Certificate (inspection only; signature not verified)\n  Subject: %s\n  Issuer: %s\n  Serial: %s\n  Valid: %s to %s\n  Subject Key Algorithm: %s (%s)\n  Signature Algorithm: %s (%s)\n",
			value.Subject, value.Issuer, value.SerialNumber, value.NotBefore, value.NotAfter,
			value.SubjectKeyInfo.KeyAlgorithm.Name, value.SubjectKeyInfo.KeyAlgorithm.OID,
			value.SignatureAlgorithm.Name, value.SignatureAlgorithm.OID)
	}
	return true, err
}

func inspectCompositeRequest(w io.Writer, csr *x509.CertificateRequest, format string, short bool, maxBytes int64) (bool, error) {
	if csr == nil {
		return false, nil
	}
	profile, selected, err := compositeProfileFromSPKI(csr.RawSubjectPublicKeyInfo, maxBytes)
	if !selected {
		if hasRFC10073RequestSignature(csr.Raw) {
			return true, composite.ErrProfile
		}
		return false, nil
	}
	if err != nil {
		return true, fmt.Errorf("invalid composite subject key: %w", err)
	}
	parsed, err := composite.ParseCertificateRequest(csr.Raw, utils.CompositeDERLimits(maxBytes))
	if err != nil {
		return true, fmt.Errorf("invalid composite certificate request: %w", err)
	}
	if parsed.Profile() != profile {
		return true, composite.ErrProfile
	}
	algorithm, err := compositeAlgorithm(profile)
	if err != nil {
		return true, err
	}
	switch format {
	case "pem":
		return false, nil
	case "json":
		value := struct {
			Subject             string             `json:"subject"`
			SubjectKeyAlgorithm inspectedAlgorithm `json:"subject_key_algorithm"`
			SignatureAlgorithm  inspectedAlgorithm `json:"signature_algorithm"`
		}{csr.Subject.String(), algorithm, algorithm}
		encoder := json.NewEncoder(w)
		encoder.SetIndent("", "  ")
		return true, encoder.Encode(value)
	case "text":
		if short {
			_, err = fmt.Fprintf(w, "%s (subject key: %s; signature: %s)\n",
				csr.Subject, algorithm.Name, algorithm.Name)
		} else {
			_, err = fmt.Fprintf(w,
				"Certificate Request (inspection only; signature not verified)\n  Subject: %s\n  Subject Key Algorithm: %s (%s)\n  Signature Algorithm: %s (%s)\n",
				csr.Subject, algorithm.Name, algorithm.OID, algorithm.Name, algorithm.OID)
		}
		return true, err
	default:
		return true, fmt.Errorf("unsupported inspection format %q", format)
	}
}
