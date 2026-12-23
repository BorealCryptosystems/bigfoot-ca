// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"fmt"
	"io"

	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

type slhInspectionAlgorithm struct {
	Name string `json:"name"`
	OID  string `json:"oid"`
}

type slhCertificateInspection struct {
	Subject        string `json:"subject"`
	Issuer         string `json:"issuer,omitempty"`
	SerialNumber   string `json:"serial_number,omitempty"`
	NotBefore      string `json:"not_before,omitempty"`
	NotAfter       string `json:"not_after,omitempty"`
	SubjectKeyInfo struct {
		KeyAlgorithm slhInspectionAlgorithm `json:"key_algorithm"`
	} `json:"subject_key_info"`
	SignatureAlgorithm slhInspectionAlgorithm `json:"signature_algorithm"`
}

func inspectSLHCertificate(cert *x509.Certificate, maxBytes int64) (bool, slhCertificateInspection, error) {
	if cert == nil || kemSubject(cert.RawSubjectPublicKeyInfo) || !certificateHasSLH(cert.Raw) {
		return false, slhCertificateInspection{}, nil
	}
	if certificateHasComposite(cert) {
		if int64(len(cert.Raw)) > maxBytes {
			return true, slhCertificateInspection{}, composite.ErrSLHPath
		}
		return false, slhCertificateInspection{}, nil
	}
	parsed, err := composite.ParseSLHCertificate(cert.Raw, utils.SLHDERLimits(maxBytes))
	if err != nil {
		return true, slhCertificateInspection{}, err
	}
	metadata, err := parsed.Metadata()
	if err != nil {
		return true, slhCertificateInspection{}, err
	}
	keyAlgorithm, err := slhSPKIAlgorithm(parsed.SubjectPublicKeyInfoDER())
	if err != nil {
		return true, slhCertificateInspection{}, err
	}
	signatureAlgorithm, err := slhSignedAlgorithm(cert.Raw)
	if err != nil {
		return true, slhCertificateInspection{}, err
	}
	value := slhCertificateInspection{
		Subject:            metadata.Subject.String(),
		Issuer:             metadata.Issuer.String(),
		SerialNumber:       metadata.SerialNumber.String(),
		NotBefore:          metadata.NotBefore.UTC().Format("2006-01-02T15:04:05Z"),
		NotAfter:           metadata.NotAfter.UTC().Format("2006-01-02T15:04:05Z"),
		SignatureAlgorithm: signatureAlgorithm,
	}
	value.SubjectKeyInfo.KeyAlgorithm = keyAlgorithm
	return true, value, nil
}

func writeSLHCertificateInspection(w io.Writer, cert *x509.Certificate,
	format string, short bool, maxBytes int64,
) (bool, error) {
	handled, value, err := inspectSLHCertificate(cert, maxBytes)
	if !handled || err != nil {
		return handled, err
	}
	switch format {
	case "text":
		if short {
			_, err = fmt.Fprintf(w, "%s (subject key: %s; signature: %s)\n",
				value.Subject, value.SubjectKeyInfo.KeyAlgorithm.Name,
				value.SignatureAlgorithm.Name)
		} else {
			_, err = fmt.Fprintf(w,
				"Certificate (inspection only; signature not verified)\n  Subject: %s\n  Issuer: %s\n  Serial: %s\n  Valid: %s to %s\n  Subject Key Algorithm: %s (%s)\n  Signature Algorithm: %s (%s)\n",
				value.Subject, value.Issuer, value.SerialNumber,
				value.NotBefore, value.NotAfter,
				value.SubjectKeyInfo.KeyAlgorithm.Name,
				value.SubjectKeyInfo.KeyAlgorithm.OID,
				value.SignatureAlgorithm.Name, value.SignatureAlgorithm.OID)
		}
		return true, err
	default:
		return true, fmt.Errorf("unsupported SLH inspection format %q", format)
	}
}

func inspectSLHRequest(w io.Writer, csr *x509.CertificateRequest,
	format string, short bool, maxBytes int64,
) (bool, error) {
	if csr == nil || !slhSPKI(csr.RawSubjectPublicKeyInfo) &&
		!hasRFC9909RequestSignature(csr.Raw) {
		return false, nil
	}
	parsed, err := composite.ParseSLHCertificateRequest(csr.Raw,
		utils.SLHDERLimits(maxBytes))
	if err != nil {
		return true, err
	}
	profile := parsed.PublicKey().Profile()
	algorithm, err := inspectedSLHProfile(profile)
	if err != nil {
		return true, err
	}
	metadata, err := parsed.Metadata()
	if err != nil {
		return true, err
	}
	switch format {
	case "text":
		if short {
			_, err = fmt.Fprintf(w, "%s (subject key: %s; signature: %s)\n",
				metadata.Subject, algorithm.Name, algorithm.Name)
		} else {
			_, err = fmt.Fprintf(w,
				"Certificate Request (inspection only; possession signature verified)\n  Subject: %s\n  Subject Key Algorithm: %s (%s)\n  Signature Algorithm: %s (%s)\n",
				metadata.Subject, algorithm.Name, algorithm.OID,
				algorithm.Name, algorithm.OID)
		}
		return true, err
	case "json":
		value := struct {
			Subject             string                 `json:"subject"`
			SubjectKeyAlgorithm slhInspectionAlgorithm `json:"subject_key_algorithm"`
			SignatureAlgorithm  slhInspectionAlgorithm `json:"signature_algorithm"`
		}{metadata.Subject.String(), algorithm, algorithm}
		encoder := json.NewEncoder(w)
		encoder.SetIndent("", "  ")
		return true, encoder.Encode(value)
	case "pem":
		return false, nil
	default:
		return true, fmt.Errorf("unsupported SLH inspection format %q", format)
	}
}

func inspectedSLHProfile(profile slhdsa.Profile) (slhInspectionAlgorithm, error) {
	oid, err := profile.OID()
	if err != nil {
		return slhInspectionAlgorithm{}, err
	}
	return slhInspectionAlgorithm{Name: profile.String(), OID: oid.String()}, nil
}

func slhSPKIAlgorithm(spkiDER []byte) (slhInspectionAlgorithm, error) {
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		Key       asn1.BitString
	}
	rest, err := asn1.Unmarshal(spkiDER, &spki)
	if err != nil || len(rest) != 0 {
		return slhInspectionAlgorithm{}, composite.ErrSLHPath
	}
	if profile, err := slhdsa.ProfileByOID(spki.Algorithm.Algorithm); err == nil {
		return inspectedSLHProfile(profile)
	}
	return slhInspectionAlgorithm{
		Name: spki.Algorithm.Algorithm.String(),
		OID:  spki.Algorithm.Algorithm.String(),
	}, nil
}

func slhSignedAlgorithm(der []byte) (slhInspectionAlgorithm, error) {
	var signed struct {
		TBS       asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}
	rest, err := asn1.Unmarshal(der, &signed)
	if err != nil || len(rest) != 0 {
		return slhInspectionAlgorithm{}, composite.ErrSLHPath
	}
	if profile, err := slhdsa.ProfileByOID(signed.Algorithm.Algorithm); err == nil {
		return inspectedSLHProfile(profile)
	}
	return slhInspectionAlgorithm{
		Name: signed.Algorithm.Algorithm.String(),
		OID:  signed.Algorithm.Algorithm.String(),
	}, nil
}
