// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package cautils

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"net"
	"strings"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
)

const acmeValidationProtocol = "acme-tls/1"

// RFC 8737 uses a fresh, self-signed validation certificate. Its critical
// extension binds the same key authorization as HTTP-01 and DNS-01. This
// deliberately uses the existing ACME account thumbprint for all account
// algorithms, independently of both the leaf and the TLS challenge key.
func identityTLSConfig(name string, digest [32]byte) (*tls.Config, error) {
	extension, err := asn1.Marshal(digest[:])
	if err != nil {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		NotBefore: now.Add(-time.Minute),
		NotAfter:  now.Add(time.Hour),
		KeyUsage:  x509.KeyUsageDigitalSignature,
		ExtraExtensions: []pkix.Extension{{
			Id:       asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 31},
			Critical: true,
			Value:    extension,
		}},
	}
	if ip := net.ParseIP(name); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		if err := checkChallengeDNS(name); err != nil || strings.Contains(name, "*") {
			return nil, errors.New("invalid TLS-ALPN-01 name")
		}
		tmpl.DNSNames = []string{name}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return nil, err
	}
	wantSNI := strings.TrimSuffix(acme.TLSALPN01ServerName(name), ".")
	cert := &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	return &tls.Config{
		MinVersion:             tls.VersionTLS12,
		NextProtos:             []string{acmeValidationProtocol},
		SessionTicketsDisabled: true,
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if !strings.EqualFold(hello.ServerName, wantSNI) || len(hello.SupportedProtos) != 1 || hello.SupportedProtos[0] != acmeValidationProtocol {
				return nil, errors.New("incorrect TLS-ALPN-01 SNI or protocol")
			}
			return cert, nil
		},
	}, nil
}

// Limit the standalone listener to a single handshake at a time, bound
// each handshake like the HTTP-01 listener and exchange no application data.
func validateTLSALPN(addr, name string, digest [32]byte, activate func() error) (result error) {
	config, err := identityTLSConfig(name, digest)
	if err != nil {
		return err
	}
	if addr == "" {
		addr = ":443"
	}
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				done <- err
				return
			}
			handshake, stop := context.WithTimeout(ctx, 15*time.Second)
			// An unrelated connection must never activate a challenge or
			// prevent the CA from connecting after a rejected handshake.
			_ = tls.Server(conn, config).HandshakeContext(handshake)
			stop()
			_ = conn.Close()
		}
	}()
	defer func() {
		cancel()
		result = errors.Join(result, listener.Close())
		if err := <-done; !errors.Is(err, net.ErrClosed) {
			result = errors.Join(result, err)
		}
	}()
	return activate()
}
