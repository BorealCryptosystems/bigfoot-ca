// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"crypto/tls"
	"errors"
	"fmt"
	"slices"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	mtctls "github.com/BorealCryptosystems/bigfoot-ca/crypto/mtctls"
)

// TLSClientAuth controls the CertificateRequest and client authentication on
// both HTTPS listeners. An omitted mode retains the CA's authentication mode.
// The two lists independently constrain CertificateVerify and X.509 signatures.
type TLSClientAuth struct {
	Mode                           string   `json:"mode,omitempty"`
	SignatureAlgorithms            []string `json:"signatureAlgorithms,omitempty"`
	CertificateSignatureAlgorithms []string `json:"certificateSignatureAlgorithms,omitempty"`
}

// ListenerTLS contains validated listener settings in wire format. Nil lists
// retain the TLS implementation's defaults and mandatory runtime restrictions.
// Each result owns its slices and optional session ticket setting.
type ListenerTLS struct {
	CipherSuitesTLS13                    []uint16
	SupportedGroups                      []tls.CurveID
	ServerSignatureAlgorithms            []uint16
	ClientSignatureAlgorithms            []uint16
	ClientCertificateSignatureAlgorithms []uint16
	ClientAuth                           tls.ClientAuthType
	ClientAuthExplicit                   bool
	SessionTickets                       *bool
	Explicit                             bool
}

// ResolveListenerTLS validates the API and ACME listener policy without
// changing c or its outbound TLS configuration. It accepts an uninitialized
// Config, applying the same version defaults as Validate. A non-nil error
// means the caller must not start or reload either listener.
func (c *Config) ResolveListenerTLS() (ListenerTLS, error) {
	if c == nil {
		return ListenerTLS{}, errors.New("missing listener configuration")
	}
	options := c.TLS
	if options == nil {
		options = &DefaultTLSOptions
	}
	minimum, maximum := options.MinVersion, options.MaxVersion
	if minimum == 0 {
		minimum = DefaultTLSMinVersion
	}
	if maximum == 0 {
		maximum = DefaultTLSMaxVersion
	}
	if minimum.Validate() != nil || maximum.Validate() != nil {
		return ListenerTLS{}, errors.New("invalid TLS version")
	}
	if minimum > maximum {
		return ListenerTLS{}, errors.New("tls minVersion cannot exceed tls maxVersion")
	}

	policy := ListenerTLS{
		ClientAuth: tls.VerifyClientCertIfGiven,
		Explicit: options.CipherSuitesTLS13 != nil || options.SupportedGroups != nil ||
			options.ServerSignatureAlgorithms != nil || options.ClientAuth != nil ||
			options.SessionTickets != nil,
	}
	if c.AuthorityConfig != nil && capability.IsComposite(c.AuthorityConfig.X509Profile) {
		policy.ClientAuth = tls.NoClientCert
	}
	if c.RequireClientCertificate {
		policy.ClientAuth = tls.RequireAndVerifyClientCert
	}
	if c.PQClientTLSProfile {
		if !c.RequireClientCertificate {
			return ListenerTLS{}, errors.New("PQ client TLS profile requires strict HTTPS client authentication")
		}
		if policy.Explicit || maximum < 1.3 {
			return ListenerTLS{}, errors.New("pqClientTLSProfile conflicts with the listener TLS policy")
		}
	}
	if !policy.Explicit {
		return policy, nil
	}
	if c.MTC != nil {
		return ListenerTLS{}, errors.New("listener TLS policy is unavailable for an MTC authority")
	}
	if options.SessionTickets != nil {
		tickets := *options.SessionTickets
		policy.SessionTickets = &tickets
	}
	var err error
	policy.CipherSuitesTLS13, err = listenerList("cipherSuitesTLS13", options.CipherSuitesTLS13, tls13Suite)
	if err != nil {
		return ListenerTLS{}, err
	}
	policy.SupportedGroups, err = listenerList("supportedGroups", options.SupportedGroups, listenerGroup)
	if err != nil {
		return ListenerTLS{}, err
	}
	if maximum < 1.3 && (policy.CipherSuitesTLS13 != nil || slices.ContainsFunc(policy.SupportedGroups, tls13Group)) {
		return ListenerTLS{}, errors.New("TLS 1.3 cipher suites and key exchange groups require tls.maxVersion 1.3")
	}
	policy.ServerSignatureAlgorithms, err = listenerList("serverSignatureAlgorithms", options.ServerSignatureAlgorithms, handshakeScheme)
	if err != nil {
		return ListenerTLS{}, err
	}
	if options.ClientAuth != nil {
		if err := policy.setClientAuth(options.ClientAuth, c.RequireClientCertificate); err != nil {
			return ListenerTLS{}, err
		}
	}
	// TLS 1.2 uses a different CertificateRequest format. Never negotiate it
	// when a caller requires restrictions that only apply to TLS 1.3.
	if minimum < 1.3 && (policy.ServerSignatureAlgorithms != nil || policy.ClientSignatureAlgorithms != nil ||
		policy.ClientCertificateSignatureAlgorithms != nil) {
		return ListenerTLS{}, errors.New("TLS signature restrictions require tls.minVersion 1.3")
	}
	return policy, nil
}

func (p *ListenerTLS) setClientAuth(settings *TLSClientAuth, required bool) error {
	p.ClientAuthExplicit = settings.Mode != ""
	switch settings.Mode {
	case "":
		if settings.SignatureAlgorithms == nil && settings.CertificateSignatureAlgorithms == nil {
			return errors.New("empty tls.clientAuth")
		}
	case "none":
		p.ClientAuth = tls.NoClientCert
	case "verifyIfGiven":
		p.ClientAuth = tls.VerifyClientCertIfGiven
	case "requireAndVerify":
		p.ClientAuth = tls.RequireAndVerifyClientCert
	default:
		return errors.New("invalid tls.clientAuth.mode")
	}
	if required && p.ClientAuth != tls.RequireAndVerifyClientCert {
		return errors.New("requireClientCertificate conflicts with tls.clientAuth.mode")
	}
	if p.ClientAuth == tls.NoClientCert &&
		(settings.SignatureAlgorithms != nil || settings.CertificateSignatureAlgorithms != nil) {
		return errors.New("TLS client signature restrictions require client authentication")
	}
	var err error
	p.ClientSignatureAlgorithms, err = listenerList("clientAuth.signatureAlgorithms", settings.SignatureAlgorithms, handshakeScheme)
	if err != nil {
		return err
	}
	p.ClientCertificateSignatureAlgorithms, err = listenerList("clientAuth.certificateSignatureAlgorithms",
		settings.CertificateSignatureAlgorithms, certificateScheme)
	return err
}

func listenerList[T ~uint16](field string, names []string, lookup func(string) (T, bool)) ([]T, error) {
	if names == nil {
		return nil, nil
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("tls.%s cannot be empty", field)
	}
	var values []T
	for index, name := range names {
		value, ok := lookup(name)
		if !ok || slices.Contains(values, value) {
			return nil, fmt.Errorf("unsupported or duplicate value in tls.%s at index %d", field, index)
		}
		values = append(values, value)
	}
	return values, nil
}

func tls13Suite(name string) (uint16, bool) {
	switch value := cipherSuites[name]; value {
	case tls.TLS_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384, tls.TLS_CHACHA20_POLY1305_SHA256:
		return value, true
	default:
		return 0, false
	}
}

func listenerGroup(name string) (tls.CurveID, bool) {
	switch name {
	case "CurveP256":
		return tls.CurveP256, true
	case "CurveP384":
		return tls.CurveP384, true
	case "CurveP521":
		return tls.CurveP521, true
	case "X25519":
		return tls.X25519, true
	case "X25519MLKEM768":
		return tls.X25519MLKEM768, true
	case "SecP256r1MLKEM768":
		return tls.SecP256r1MLKEM768, true
	case "SecP384r1MLKEM1024":
		return tls.SecP384r1MLKEM1024, true
	case "MLKEM1024":
		return tls.MLKEM1024, true
	default:
		return 0, false
	}
}

func tls13Group(group tls.CurveID) bool {
	switch group {
	case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.MLKEM1024:
		return true
	default:
		return false
	}
}

func certificateScheme(name string) (uint16, bool) {
	value, ok := mtctls.SignatureSchemeByName(name)
	switch value {
	case mtctls.PKCS1WithSHA1, mtctls.ECDSAWithSHA1:
		return 0, false
	default:
		return uint16(value), ok
	}
}

func handshakeScheme(name string) (uint16, bool) {
	value, ok := certificateScheme(name)
	switch tls.SignatureScheme(value) {
	case tls.PKCS1WithSHA256, tls.PKCS1WithSHA384, tls.PKCS1WithSHA512:
		return 0, false
	default:
		return value, ok
	}
}
