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
	"net/http"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
)

type slhProofV1Limits struct {
	bodyBytes        int64
	proofBytes       int64
	certificateBytes int64
	chainBytes       int64
	certificates     int
}

func defaultSLHProofV1Limits() slhProofV1Limits {
	return slhProofV1LimitsFromPolicy((&config.Config{}).EffectiveSLHProofPolicy())
}

func slhProofV1LimitsFromPolicy(policy config.SLHProofPolicy) slhProofV1Limits {
	return slhProofV1Limits{
		bodyBytes:        policy.BodyBytes,
		proofBytes:       policy.JWSBytes,
		certificateBytes: policy.CertificateDERBytes,
		chainBytes:       policy.ChainDERBytes,
		certificates:     policy.MaxCertificates,
	}
}

func (limits slhProofV1Limits) valid() bool {
	return limits.bodyBytes > 0 && limits.proofBytes > 0 &&
		limits.certificateBytes > 0 && limits.chainBytes > 0 &&
		limits.certificates > 0 && limits.bodyBytes < int64(^uint64(0)>>1)
}

type slhProofV1Envelope struct {
	proof         string
	certificate   []byte
	intermediates [][]byte
	request       json.RawMessage
}

// SLHProofV1Envelope contains a bounded proof, optional public certificate
// path and exact signed request bytes. The returned slices belong to the
// caller. A missing certificate selects the server's thumbprint index.
type SLHProofV1Envelope struct {
	Proof            string
	PresentedLeafDER []byte
	IntermediatesDER [][]byte
	Request          json.RawMessage
}

// ReadSLHProofV1Envelope applies the effective authority policy to a proof
// body. It rejects ambiguous JSON, unsupported encoding and size excess
// before any authentication or authorization decision.
func ReadSLHProofV1Envelope(r *http.Request,
	policy config.SLHProofPolicy,
) (SLHProofV1Envelope, error) {
	parsed, err := readSLHProofV1Envelope(r,
		slhProofV1LimitsFromPolicy(policy))
	if err != nil {
		return SLHProofV1Envelope{}, err
	}
	return SLHProofV1Envelope{
		Proof:            parsed.proof,
		PresentedLeafDER: parsed.certificate,
		IntermediatesDER: parsed.intermediates,
		Request:          parsed.request,
	}, nil
}

// readSLHProofV1Envelope bounds encoded bytes before parsing, including
// chunked transfers. The total body bound takes precedence when otherwise
// valid fields have a heavily escaped JSON representation.
func readSLHProofV1Envelope(r *http.Request, limits slhProofV1Limits) (slhProofV1Envelope, error) {
	if r == nil || r.Body == nil || !limits.valid() {
		return slhProofV1Envelope{}, errors.New("SLH proof body or encoding is invalid")
	}
	for _, coding := range r.Header.Values("Content-Encoding") {
		if !strings.EqualFold(strings.TrimSpace(coding), "identity") {
			return slhProofV1Envelope{}, errors.New("compressed SLH proof body is not accepted")
		}
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, limits.bodyBytes+1))
	if err != nil || int64(len(body)) > limits.bodyBytes {
		return slhProofV1Envelope{}, errors.New("SLH proof body exceeds its limit or cannot be read")
	}
	return parseSLHProofV1Envelope(body, limits)
}

func parseSLHProofV1Envelope(body []byte, limits slhProofV1Limits) (slhProofV1Envelope, error) {
	var envelope slhProofV1Envelope
	if !limits.valid() || int64(len(body)) > limits.bodyBytes {
		return envelope, errors.New("SLH proof body exceeds its limit")
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	start, err := decoder.Token()
	if err != nil || start != json.Delim('{') {
		return envelope, errors.New("SLH proof envelope is invalid")
	}
	seen := make(map[string]bool, 5)
	var version int
	var certificate string
	var intermediates []string
	for decoder.More() {
		name, err := decoder.Token()
		field, valid := name.(string)
		if err != nil || !valid || seen[field] {
			return slhProofV1Envelope{}, errors.New("SLH proof envelope field is ambiguous")
		}
		seen[field] = true
		switch field {
		case "version":
			err = decoder.Decode(&version)
		case "proof":
			err = decoder.Decode(&envelope.proof)
		case "certificate":
			err = decoder.Decode(&certificate)
		case "intermediates":
			err = decoder.Decode(&intermediates)
		case "request":
			err = decoder.Decode(&envelope.request)
		default:
			return slhProofV1Envelope{}, errors.New("SLH proof envelope field is unsupported")
		}
		if err != nil {
			return slhProofV1Envelope{}, errors.New("SLH proof envelope field is invalid")
		}
	}
	end, err := decoder.Token()
	if err != nil || end != json.Delim('}') || decoder.Decode(new(any)) != io.EOF ||
		version != 1 || !seen["version"] || !seen["proof"] ||
		!seen["intermediates"] || !seen["request"] ||
		bytes.Equal(envelope.request, []byte("null")) ||
		len(envelope.request) == 0 || envelope.request[0] != '{' ||
		int64(len(envelope.proof)) > limits.proofBytes || envelope.proof == "" {
		return slhProofV1Envelope{}, errors.New("SLH proof envelope is invalid")
	}
	if seen["certificate"] {
		if certificate == "" ||
			!slhProofBase64MayFit(certificate, limits.certificateBytes) {
			return slhProofV1Envelope{}, errors.New("SLH proof certificate is invalid")
		}
		envelope.certificate, err = base64.StdEncoding.Strict().DecodeString(certificate)
		if err != nil || len(envelope.certificate) == 0 ||
			int64(len(envelope.certificate)) > limits.certificateBytes {
			return slhProofV1Envelope{}, errors.New("SLH proof certificate is invalid")
		}
	}
	if intermediates == nil || len(intermediates) > limits.certificates-1 ||
		len(intermediates) > 0 && !seen["certificate"] {
		return slhProofV1Envelope{}, errors.New("SLH proof chain is invalid")
	}
	chainBytes := int64(len(envelope.certificate))
	for _, encoded := range intermediates {
		if encoded == "" ||
			!slhProofBase64MayFit(encoded, limits.certificateBytes) {
			return slhProofV1Envelope{}, errors.New("SLH proof intermediate is invalid")
		}
		der, err := base64.StdEncoding.Strict().DecodeString(encoded)
		if err != nil || len(der) == 0 || int64(len(der)) > limits.certificateBytes {
			return slhProofV1Envelope{}, errors.New("SLH proof intermediate is invalid")
		}
		chainBytes += int64(len(der))
		if chainBytes > limits.chainBytes {
			return slhProofV1Envelope{}, errors.New("SLH proof chain exceeds its limit")
		}
		envelope.intermediates = append(envelope.intermediates, der)
	}
	if chainBytes > limits.chainBytes {
		return slhProofV1Envelope{}, errors.New("SLH proof chain exceeds its limit")
	}
	if err := rejectSLHProofV1JSONDuplicates(envelope.request); err != nil {
		return slhProofV1Envelope{}, err
	}
	return envelope, nil
}

func slhProofBase64MayFit(encoded string, maxDERBytes int64) bool {
	if maxDERBytes <= 0 {
		return false
	}
	groups := maxDERBytes / 3
	if maxDERBytes%3 != 0 {
		groups++
	}
	if groups > math.MaxInt64/4 {
		return true // The enclosing body bound still limits this allocation.
	}
	return int64(len(encoded)) <= groups*4
}

func rejectSLHProofV1JSONDuplicates(encoded []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	if err := walkSLHProofV1JSON(decoder, 0); err != nil ||
		decoder.Decode(new(any)) != io.EOF {
		return errors.New("SLH proof request JSON is ambiguous")
	}
	return nil
}

// The envelope object consumes one level of encoding/json's 10,000-level
// limit. Reserve it while detecting duplicate keys in the request object.
func walkSLHProofV1JSON(decoder *json.Decoder, depth int) error {
	if depth >= 10000 {
		return errors.New("SLH proof request nesting exceeds JSON limit")
	}
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	opening, isDelimiter := token.(json.Delim)
	if !isDelimiter {
		return nil
	}
	switch opening {
	case '{':
		seen := make(map[string]bool)
		for decoder.More() {
			name, err := decoder.Token()
			field, valid := name.(string)
			if err != nil || !valid || seen[field] {
				return errors.New("SLH proof request has duplicate field")
			}
			seen[field] = true
			if err := walkSLHProofV1JSON(decoder, depth+1); err != nil {
				return err
			}
		}
		_, err = decoder.Token()
		return err
	case '[':
		for decoder.More() {
			if err := walkSLHProofV1JSON(decoder, depth+1); err != nil {
				return err
			}
		}
		_, err = decoder.Token()
		return err
	default:
		return errors.New("SLH proof request JSON is invalid")
	}
}
