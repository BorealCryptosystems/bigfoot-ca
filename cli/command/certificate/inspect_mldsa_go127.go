//go:build go1.27

package certificate

import (
	"crypto/mldsa"
	"crypto/x509"
	"encoding/json"
	"fmt"
)

type inspectedAlgorithm struct {
	Name string `json:"name"`
	OID  string `json:"oid"`
}

func inspectJSONAlgorithms(value any, publicKey any, signature x509.SignatureAlgorithm, certificate bool) (any, error) {
	var publicAlgorithm *inspectedAlgorithm
	if key, ok := publicKey.(*mldsa.PublicKey); ok {
		algorithm, err := inspectedMLDSA(key.Parameters().String())
		if err != nil {
			return nil, err
		}
		publicAlgorithm = &algorithm
	}

	var signatureAlgorithm *inspectedAlgorithm
	switch signature {
	case x509.MLDSA44, x509.MLDSA65, x509.MLDSA87:
		algorithm, err := inspectedMLDSA(signature.String())
		if err != nil {
			return nil, err
		}
		signatureAlgorithm = &algorithm
	}
	if publicAlgorithm == nil && signatureAlgorithm == nil {
		return value, nil
	}

	encoded, err := json.Marshal(value)
	if err != nil {
		return nil, fmt.Errorf("marshal certificate inspection: %w", err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &fields); err != nil {
		return nil, fmt.Errorf("decode certificate inspection: %w", err)
	}
	if certificate {
		if publicAlgorithm != nil {
			var subjectKeyInfo map[string]json.RawMessage
			if err := json.Unmarshal(fields["subject_key_info"], &subjectKeyInfo); err != nil || subjectKeyInfo == nil {
				return nil, fmt.Errorf("decode certificate subject key information: %v", err)
			}
			subjectKeyInfo["key_algorithm"], err = json.Marshal(publicAlgorithm)
			if err != nil {
				return nil, err
			}
			fields["subject_key_info"], err = json.Marshal(subjectKeyInfo)
			if err != nil {
				return nil, err
			}
		}
		if signatureAlgorithm != nil {
			fields["signature_algorithm"], err = json.Marshal(signatureAlgorithm)
			if err != nil {
				return nil, err
			}
		}
	} else {
		if publicAlgorithm != nil {
			fields["PublicKeyAlgorithm"], err = json.Marshal(publicAlgorithm)
			if err != nil {
				return nil, err
			}
		}
		if signatureAlgorithm != nil {
			fields["SignatureAlgorithm"], err = json.Marshal(signatureAlgorithm)
			if err != nil {
				return nil, err
			}
		}
	}
	return fields, nil
}

func inspectedMLDSA(name string) (inspectedAlgorithm, error) {
	switch name {
	case "ML-DSA-44":
		return inspectedAlgorithm{Name: name, OID: "2.16.840.1.101.3.4.3.17"}, nil
	case "ML-DSA-65":
		return inspectedAlgorithm{Name: name, OID: "2.16.840.1.101.3.4.3.18"}, nil
	case "ML-DSA-87":
		return inspectedAlgorithm{Name: name, OID: "2.16.840.1.101.3.4.3.19"}, nil
	default:
		return inspectedAlgorithm{}, fmt.Errorf("unsupported ML-DSA parameter set %q", name)
	}
}
