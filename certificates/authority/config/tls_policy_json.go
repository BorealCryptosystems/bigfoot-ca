// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
)

// listenerJSON runs during the root object scan. Check before encoding/json
// can collapse duplicate names, merge objects, or treat null as omission.
type listenerJSON struct {
	tlsSeen bool
	pqSeen  bool
	require *bool
	mode    string
}

func (l *listenerJSON) check(name string, value json.RawMessage) error {
	switch {
	case strings.EqualFold(name, "tls"):
		if name != "tls" || l.tlsSeen {
			return errors.New("duplicate or noncanonical tls setting")
		}
		l.tlsSeen = true
		if err := l.fields(value, false); err != nil {
			return err
		}
	case strings.EqualFold(name, "requireClientCertificate"):
		if name != "requireClientCertificate" || l.require != nil ||
			json.Unmarshal(value, &l.require) != nil || l.require == nil {
			return errors.New("invalid or duplicate requireClientCertificate setting")
		}
	case strings.EqualFold(name, "pqClientTLSProfile"):
		if name != "pqClientTLSProfile" || l.pqSeen || bytes.Equal(value, []byte("null")) {
			return errors.New("invalid or duplicate pqClientTLSProfile setting")
		}
		l.pqSeen = true
	default:
		return nil
	}
	if l.require != nil && l.mode != "" && *l.require != (l.mode == "requireAndVerify") {
		return errors.New("requireClientCertificate conflicts with tls.clientAuth.mode")
	}
	return nil
}

// fields receives one complete JSON value from the enclosing object decoder.
// The only nested object permitted here is tls.clientAuth.
func (l *listenerJSON) fields(data []byte, client bool) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	start, err := decoder.Token()
	if err != nil || start != json.Delim('{') {
		return errors.New("TLS configuration must be an object")
	}
	seen := make(map[string]bool)
	for decoder.More() {
		key, err := decoder.Token()
		name, ok := key.(string)
		if err != nil || !ok || seen[name] {
			return errors.New("invalid or duplicate TLS configuration field")
		}
		seen[name] = true
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return err
		}
		// Existing TLSOptions values serialize nil cipherSuites as null.
		if bytes.Equal(value, []byte("null")) && name != "cipherSuites" {
			return errors.New("TLS configuration field cannot be null")
		}
		if client {
			switch name {
			case "mode":
				if json.Unmarshal(value, &l.mode) != nil || l.mode == "" {
					return errors.New("invalid tls.clientAuth.mode")
				}
			case "signatureAlgorithms", "certificateSignatureAlgorithms":
			default:
				return errors.New("unknown tls.clientAuth field")
			}
			continue
		}
		switch name {
		case "clientAuth":
			if err := l.fields(value, true); err != nil {
				return err
			}
		case "cipherSuites", "minVersion", "maxVersion", "renegotiation",
			"cipherSuitesTLS13", "supportedGroups", "serverSignatureAlgorithms", "sessionTickets":
		default:
			return errors.New("unknown tls field")
		}
	}
	_, err = decoder.Token()
	return err
}
