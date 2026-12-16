// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
)

// mtcLifecycleRequest is the versioned extension of ACME finalize. The
// certificate is the exact DER presented by the client, not a chain or an
// identifier that could silently select another MTC representation.
type mtcLifecycleRequest struct {
	Version             int
	Operation           string
	PreviousCertificate []byte
	Proof               string
}

// parseMTCFinalizePayload rejects ambiguous top-level fields before the CSR
// and optional lifecycle extension are interpreted. Ordinary ACME finalize
// parsing remains unchanged outside the configured MTC provisioner.
func parseMTCFinalizePayload(payload []byte) (FinalizeRequest, error) {
	var request FinalizeRequest
	decoder := json.NewDecoder(bytes.NewReader(payload))
	if start, err := decoder.Token(); err != nil || start != json.Delim('{') {
		return request, errors.New("MTC finalize payload must be an object")
	}
	seen := make(map[string]bool, 2)
	for decoder.More() {
		name, err := decoder.Token()
		field, ok := name.(string)
		if err != nil || !ok || seen[field] {
			return FinalizeRequest{}, errors.New("ambiguous MTC finalize field")
		}
		seen[field] = true
		switch field {
		case "csr":
			err = decoder.Decode(&request.CSR)
		case "mtcLifecycle":
			err = decoder.Decode(&request.MTCLifecycle)
		default:
			return FinalizeRequest{}, errors.New("unknown MTC finalize field")
		}
		if err != nil {
			return FinalizeRequest{}, errors.New("invalid MTC finalize field")
		}
	}
	if end, err := decoder.Token(); err != nil || end != json.Delim('}') ||
		decoder.Decode(new(any)) != io.EOF || !seen["csr"] ||
		request.CSR == "" ||
		seen["mtcLifecycle"] && (len(request.MTCLifecycle) == 0 ||
			bytes.Equal(request.MTCLifecycle, []byte("null"))) {
		return FinalizeRequest{}, errors.New("invalid MTC finalize payload")
	}
	return request, nil
}

func parseMTCLifecycle(raw json.RawMessage, maxProofBytes int) (
	mtcLifecycleRequest, error,
) {
	var request mtcLifecycleRequest
	if len(raw) == 0 || maxProofBytes <= 0 ||
		maxProofBytes > math.MaxInt-certificate.DefaultLimits().MaxCertificateBytes*2 ||
		len(raw) > certificate.DefaultLimits().MaxCertificateBytes*2+maxProofBytes {
		return request, errors.New("invalid MTC lifecycle extension length")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if start, err := decoder.Token(); err != nil || start != json.Delim('{') {
		return request, errors.New("MTC lifecycle extension must be an object")
	}
	seen := make(map[string]bool, 4)
	var previous string
	for decoder.More() {
		name, err := decoder.Token()
		field, ok := name.(string)
		if err != nil || !ok || seen[field] {
			return mtcLifecycleRequest{}, errors.New("ambiguous MTC lifecycle field")
		}
		seen[field] = true
		switch field {
		case "version":
			err = decoder.Decode(&request.Version)
		case "operation":
			err = decoder.Decode(&request.Operation)
		case "previousCertificate":
			err = decoder.Decode(&previous)
		case "proof":
			err = decoder.Decode(&request.Proof)
		default:
			return mtcLifecycleRequest{}, errors.New("unknown MTC lifecycle field")
		}
		if err != nil {
			return mtcLifecycleRequest{}, errors.New("invalid MTC lifecycle field")
		}
	}
	if end, err := decoder.Token(); err != nil || end != json.Delim('}') ||
		decoder.Decode(new(any)) != io.EOF || len(seen) != 4 ||
		request.Version != 1 ||
		(request.Operation != "renew" && request.Operation != "rekey") ||
		len(request.Proof) == 0 || len(request.Proof) > maxProofBytes {
		return mtcLifecycleRequest{}, errors.New("invalid MTC lifecycle extension")
	}
	maximum := certificate.DefaultLimits().MaxCertificateBytes
	if len(previous) == 0 || len(previous) > base64.RawURLEncoding.EncodedLen(maximum) {
		return mtcLifecycleRequest{}, errors.New("MTC previous certificate exceeds limit")
	}
	der, err := base64.RawURLEncoding.Strict().DecodeString(previous)
	if err != nil || len(der) == 0 || len(der) > maximum {
		return mtcLifecycleRequest{}, errors.New("invalid MTC previous certificate")
	}
	request.PreviousCertificate = der
	return request, nil
}

// mtcLifecycleCanonicalRequest is the exact signed application request. Its
// serialized field order and base64url spelling are fixed by the lifecycle wire
// contract; whitespace or padding in a received extension is not trusted.
func mtcLifecycleCanonicalRequest(csrDER []byte,
	request mtcLifecycleRequest,
) ([]byte, error) {
	if len(csrDER) == 0 || len(request.PreviousCertificate) == 0 ||
		(request.Operation != "renew" && request.Operation != "rekey") {
		return nil, errors.New("incomplete MTC lifecycle request")
	}
	return json.Marshal(struct {
		CSR                 string `json:"csr"`
		PreviousCertificate string `json:"previousCertificate"`
		Operation           string `json:"operation"`
	}{
		CSR: base64.RawURLEncoding.EncodeToString(csrDER),
		PreviousCertificate: base64.RawURLEncoding.EncodeToString(
			request.PreviousCertificate),
		Operation: request.Operation,
	})
}

// CanonicalMTCLifecycleRequest returns the exact application bytes bound by
// the old-key proof. Clients use this same encoding before signing a finalize
// request; the CA reconstructs it independently from the received fields.
func CanonicalMTCLifecycleRequest(csrDER, previousDER []byte,
	operation string,
) ([]byte, error) {
	return mtcLifecycleCanonicalRequest(csrDER, mtcLifecycleRequest{
		Operation: operation, PreviousCertificate: previousDER,
	})
}
