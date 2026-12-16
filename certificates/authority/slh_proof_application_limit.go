// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
)

// slhProofDecodedJSONBytes counts decoded application values and map keys
// without recursion. It excludes JSON quotes, punctuation and escape syntax;
// the enclosing HTTP body limit independently covers those encoded bytes.
func slhProofDecodedJSONBytes(raw json.RawMessage, remaining int64) (int64, error) {
	if len(raw) == 0 {
		return 0, nil
	}
	if remaining < 0 {
		return 0, errors.New("application exceeds its limit")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if decoder.Decode(&value) != nil || decoder.Decode(new(any)) != io.EOF {
		return 0, errors.New("application JSON is invalid")
	}
	queue := []any{value}
	var total int64
	add := func(size int) error {
		if size < 0 || int64(size) > remaining-total {
			return errors.New("application exceeds its limit")
		}
		total += int64(size)
		return nil
	}
	for len(queue) != 0 {
		last := len(queue) - 1
		item := queue[last]
		queue = queue[:last]
		switch typed := item.(type) {
		case nil:
		case string:
			if err := add(len(typed)); err != nil {
				return 0, err
			}
		case bool:
			if err := add(1); err != nil {
				return 0, err
			}
		case json.Number:
			if err := add(len(typed.String())); err != nil {
				return 0, err
			}
		case []any:
			queue = append(queue, typed...)
		case map[string]any:
			for key, nested := range typed {
				if err := add(len(key)); err != nil {
					return 0, err
				}
				queue = append(queue, nested)
			}
		default:
			return 0, errors.New("application JSON value is invalid")
		}
	}
	return total, nil
}

func slhProofSSHApplicationWithinLimit(value slhProofV1SSHSignApplication,
	maxBytes int64,
) bool {
	if maxBytes <= 0 {
		return false
	}
	remaining := maxBytes
	consume := func(size int) bool {
		if size < 0 || int64(size) > remaining {
			return false
		}
		remaining -= int64(size)
		return true
	}
	for _, text := range []string{
		value.Subject, value.CertType, value.KeyID,
		value.ValidAfter.String(), value.ValidBefore.String(),
	} {
		if !consume(len(text)) {
			return false
		}
	}
	if !consume(len(value.PublicKey)) || !consume(len(value.AddUserPublicKey)) {
		return false
	}
	for _, principal := range value.Principals {
		if !consume(len(principal)) {
			return false
		}
	}
	for _, san := range value.SANs {
		if !consume(len(san)) {
			return false
		}
	}
	if value.Step != nil && value.Step.SSH != nil {
		options := value.Step.SSH
		for _, text := range []string{
			options.CertType, options.KeyID,
			options.ValidAfter.String(), options.ValidBefore.String(),
		} {
			if !consume(len(text)) {
				return false
			}
		}
		for _, principal := range options.Principals {
			if !consume(len(principal)) {
				return false
			}
		}
		used, err := slhProofDecodedJSONBytes(options.TemplateData, remaining)
		if err != nil || !consume(int(used)) {
			return false
		}
	}
	used, err := slhProofDecodedJSONBytes(value.TemplateData, remaining)
	if err != nil || !consume(int(used)) {
		return false
	}
	return true
}
