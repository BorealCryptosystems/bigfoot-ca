// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"slices"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	mtctls "github.com/BorealCryptosystems/bigfoot-ca/crypto/mtctls"
)

// ConfigureListenerTLS installs the CA-managed HTTPS transport before Serve.
// The CA retains the immutable certificate selector and trust anchors. This
// adapter is only for the fixed, internally constructed CA configuration.
func (srv *Server) ConfigureListenerTLS(policy config.ListenerTLS, roots []*x509.Certificate) error {
	src := srv.TLSConfig
	if srv.serveStarted.Load() || src == nil || src.GetCertificate == nil ||
		src.GetConfigForClient != nil || src.VerifyPeerCertificate != nil ||
		src.InsecureSkipVerify || len(src.Certificates) != 0 {
		return errors.New("invalid managed HTTPS listener configuration")
	}
	if policy.ClientAuth == tls.RequireAndVerifyClientCert && !srv.RequireTLS {
		return errors.New("strict client authentication requires the CA request gate")
	}
	if policy.ClientAuthExplicit {
		src.ClientAuth = policy.ClientAuth
		if src.ClientAuth == tls.NoClientCert {
			src.ClientCAs = nil
		}
	}
	if src.ClientAuth != tls.NoClientCert && (len(roots) == 0 || src.ClientCAs == nil) {
		return errors.New("managed HTTPS listener requires client trust anchors")
	}
	if policy.ClientCertificateSignatureAlgorithms != nil {
		// Validate every issuer signature up to a configured root. The legacy
		// optional client pool also contains intermediates as trust anchors.
		src.ClientCAs = x509.NewCertPool()
		for _, root := range roots {
			if root == nil || !root.BasicConstraintsValid || !root.IsCA {
				return errors.New("invalid HTTPS trust anchor")
			}
			src.ClientCAs.AddCert(root)
		}
	}
	if policy.SessionTickets != nil {
		src.SessionTicketsDisabled = !*policy.SessionTickets
	}
	if policy.SupportedGroups != nil {
		src.CurvePreferences = slices.Clone(policy.SupportedGroups)
	}
	src.NextProtos = []string{"h2", "http/1.1"}
	signatureBudget := srv.WriteTimeout
	cfg := &mtctls.Config{
		GetCertificate: func(hello *mtctls.ClientHelloInfo) (*mtctls.Certificate, error) {
			// Configuration preflight has no live connection.
			if hello.Conn != nil && signatureBudget > 0 {
				if err := setSignatureDeadline(hello.Context(), hello.Conn, signatureBudget); err != nil {
					return nil, err
				}
			}
			// The CA renewer selects its current identity independently of SNI.
			cert, err := src.GetCertificate(&tls.ClientHelloInfo{ServerName: hello.ServerName})
			if err != nil {
				return nil, err
			}
			if cert == nil {
				return nil, errors.New("missing HTTPS identity")
			}
			return listenerIdentity(cert), nil
		},
		MinVersion:                           src.MinVersion,
		MaxVersion:                           src.MaxVersion,
		CipherSuites:                         slices.Clone(src.CipherSuites),
		CipherSuitesTLS13:                    slices.Clone(policy.CipherSuitesTLS13),
		NextProtos:                           slices.Clone(src.NextProtos),
		ClientAuth:                           mtctls.ClientAuthType(src.ClientAuth),
		ClientCAs:                            src.ClientCAs,
		ClientPathAnchors:                    slices.Clone(roots),
		SessionTicketsDisabled:               src.SessionTicketsDisabled,
		ServerSignatureAlgorithms:            convertSchemes(policy.ServerSignatureAlgorithms),
		ClientSignatureAlgorithms:            convertSchemes(policy.ClientSignatureAlgorithms),
		ClientCertificateSignatureAlgorithms: convertSchemes(policy.ClientCertificateSignatureAlgorithms),
	}
	for _, group := range src.CurvePreferences {
		cfg.CurvePreferences = append(cfg.CurvePreferences, mtctls.CurveID(group))
	}
	if src.VerifyConnection != nil {
		cfg.VerifyConnection = func(state mtctls.ConnectionState) error {
			return src.VerifyConnection(httpTLSState(state))
		}
	}
	if srv.RequirePQProfile {
		// Preserve the existing JSON shorthand, including its exact client chain.
		cfg.ServerSignatureAlgorithms = []mtctls.SignatureScheme{mtctls.MLDSA87}
		cfg.ClientSignatureAlgorithms = []mtctls.SignatureScheme{mtctls.MLDSA87}
		cfg.ClientCertificateSignatureAlgorithms = []mtctls.SignatureScheme{mtctls.MLDSA87}
		cfg.CipherSuitesTLS13 = []uint16{tls.TLS_AES_256_GCM_SHA384}
	}
	current, err := cfg.GetCertificate(&mtctls.ClientHelloInfo{})
	if err != nil {
		return err
	}
	if err := cfg.ValidateServerPolicy(current); err != nil {
		return err
	}
	srv.listenerTLS = cfg
	return nil
}

// net/http bounds the initial ClientHello by the shortest read/write limit.
// Once it arrives, allow time for CertificateVerify on both peers. net/http
// clears these deadlines after the handshake, before reading HTTP headers.
func setSignatureDeadline(ctx context.Context, conn net.Conn, budget time.Duration) error {
	deadline := time.Now().Add(budget)
	if parent, ok := ctx.Deadline(); ok && parent.Before(deadline) {
		deadline = parent
	}
	return conn.SetDeadline(deadline)
}

func listenerIdentity(cert *tls.Certificate) *mtctls.Certificate {
	return &mtctls.Certificate{
		Certificate:                  cert.Certificate,
		PrivateKey:                   cert.PrivateKey,
		Leaf:                         cert.Leaf,
		OCSPStaple:                   cert.OCSPStaple,
		SignedCertificateTimestamps:  cert.SignedCertificateTimestamps,
		SupportedSignatureAlgorithms: convertSchemes(cert.SupportedSignatureAlgorithms),
	}
}

// ValidateRenewedIdentity checks a replacement signing identity against the
// fixed listener policy before either listener can observe the new key.
// Trust, key pairing and host names are verified by the authority.
func ValidateRenewedIdentity(policy config.ListenerTLS, versions *tls.Config, identity *tls.Certificate) error {
	if versions == nil || identity == nil || identity.Leaf == nil {
		return errors.New("missing renewed HTTPS identity or policy")
	}
	cfg := mtctls.Config{
		MinVersion:                versions.MinVersion,
		MaxVersion:                versions.MaxVersion,
		CipherSuites:              versions.CipherSuites,
		CipherSuitesTLS13:         policy.CipherSuitesTLS13,
		ServerSignatureAlgorithms: convertSchemes(policy.ServerSignatureAlgorithms),
	}
	for _, group := range policy.SupportedGroups {
		cfg.CurvePreferences = append(cfg.CurvePreferences, mtctls.CurveID(group))
	}
	return cfg.ValidateServerPolicy(listenerIdentity(identity))
}

func convertSchemes[T ~uint16](src []T) []mtctls.SignatureScheme {
	if src == nil {
		return nil
	}
	result := make([]mtctls.SignatureScheme, len(src))
	for i, scheme := range src {
		result[i] = mtctls.SignatureScheme(scheme)
	}
	return result
}

type httpsListener struct {
	net.Listener
	config *mtctls.Config
}

func (l httpsListener) Accept() (net.Conn, error) {
	raw, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return httpsConn{mtctls.Server(raw, l.config)}, nil
}

// net/http in Go 1.27 performs HandshakeContext with its normal deadline,
// then uses ConnectionState for HTTP/1.1 and HTTP/2 request authentication.
type httpsConn struct {
	*mtctls.Conn
}

func (c httpsConn) ConnectionState() tls.ConnectionState {
	return httpTLSState(c.Conn.ConnectionState())
}

// Copy the public state used by CA handlers. The standard library's private
// key exporter is not transferable. CA handlers never call it.
func httpTLSState(s mtctls.ConnectionState) tls.ConnectionState {
	return tls.ConnectionState{
		Version:                     s.Version,
		HandshakeComplete:           s.HandshakeComplete,
		DidResume:                   s.DidResume,
		CipherSuite:                 s.CipherSuite,
		CurveID:                     tls.CurveID(s.CurveID),
		NegotiatedProtocol:          s.NegotiatedProtocol,
		NegotiatedProtocolIsMutual:  s.NegotiatedProtocolIsMutual,
		ServerName:                  s.ServerName,
		PeerCertificates:            s.PeerCertificates,
		VerifiedChains:              s.VerifiedChains,
		SignedCertificateTimestamps: s.SignedCertificateTimestamps,
		OCSPResponse:                s.OCSPResponse,
		TLSUnique:                   s.TLSUnique,
		ECHAccepted:                 s.ECHAccepted,
		HelloRetryRequest:           s.HelloRetryRequest,
		LocalCertificate:            s.LocalCertificate,
	}
}
