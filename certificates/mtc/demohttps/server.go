// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package demohttps serves one static page over TLS with MTC certificates.
// Relying parties must validate MTC proofs under their own trust policies.
package demohttps

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	mtctls "github.com/BorealCryptosystems/bigfoot-ca/crypto/mtctls"
	"golang.org/x/net/netutil"
)

const maxPageBytes = 1 << 20

// HandshakeMetric contains the selected certificate representation and the
// measurements observed after one server TLS handshake. CertificateDERBytes
// is the selected leaf size. CertificateMessageBytes includes the serialized
// TLS 1.3 Certificate handshake message, not record framing or encryption.
// A failed handshake may have sent CertificateMessageBytes, but its size must
// not be attributed to a successful connection. No client identifier is stored.
type HandshakeMetric struct {
	Connection              uint64
	Representation          string
	Duration                time.Duration
	BytesRead               int64
	BytesWritten            int64
	CertificateDERBytes     int
	CertificateMessageBytes int
	HandshakeComplete       bool
	DidResume               bool
	TLSVersion              uint16
	HelloRetryRequest       bool
	Success                 bool
}

// Server owns the static HTTP handler and TLS configuration. The caller owns
// the listener and must supervise Serve and Shutdown. The supplied private
// keys must not be mutated while the server is running.
type Server struct {
	httpServer *http.Server
	tlsConfig  *mtctls.Config
	onMetric   func(HandshakeMetric)
	nextID     atomic.Uint64
}

// NewStandalone serves one standalone MTC representation. The configured
// policy supplies the independently selected CA ID and expected DNS name.
// It validates startup inputs, copies the certificate and page bytes, and
// returns an error on invalid configuration. onMetric is optional; when set,
// it is called concurrently once per handshake and must not block.
func NewStandalone(domain string, standalone mtctls.Certificate,
	trust certificate.Trust, page []byte, onMetric func(HandshakeMetric),
) (*Server, error) {
	return newServer(domain, standalone, nil, 0, trust, page, onMetric)
}

// NewBoth preloads both representations of one issuance. The landmark number
// must come from an independently authenticated distribution state. The same
// startup, byte ownership and callback rules as NewStandalone apply.
func NewBoth(domain string, standalone, relative mtctls.Certificate,
	landmarkNumber uint64, trust certificate.Trust, page []byte,
	onMetric func(HandshakeMetric),
) (*Server, error) {
	relativeID, err := certificate.LandmarkTrustAnchorID(trust.CAID,
		trust.LogNumber, landmarkNumber)
	if err != nil || !bytes.Equal(relative.TrustAnchorID, relativeID) {
		return nil, errors.New("invalid landmark trust anchor ID")
	}
	return newServer(domain, standalone, &relative, landmarkNumber,
		trust, page, onMetric)
}

func newServer(domain string, standalone mtctls.Certificate,
	relative *mtctls.Certificate, landmarkNumber uint64,
	trust certificate.Trust, page []byte,
	onMetric func(HandshakeMetric),
) (*Server, error) {
	if domain == "" || len(page) == 0 || len(page) > maxPageBytes ||
		trust.DNSName != domain || trust.Purpose != x509.ExtKeyUsageServerAuth {
		return nil, errors.New("invalid MTC demo server configuration")
	}
	trust.Now = time.Now().UTC()
	if err := trust.Validate(); err != nil {
		return nil, fmt.Errorf("invalid MTC trust policy: %w", err)
	}
	standaloneCopy, err := checkIdentity(domain, standalone, trust,
		certificate.RepresentationStandalone)
	if err != nil {
		return nil, err
	}
	standalonePattern, err := transport.StandaloneGroupPattern(trust.CAID)
	if err != nil || !setGroupPattern(&standaloneCopy, standalonePattern) {
		return nil, errors.New("standalone MTC group pattern is invalid")
	}
	var relativeCopy *mtctls.Certificate
	if relative != nil {
		checked, checkErr := checkIdentity(domain, *relative, trust,
			certificate.RepresentationLandmarkRelative)
		if checkErr != nil {
			return nil, checkErr
		}
		if !bytes.Equal(standaloneCopy.Leaf.RawTBSCertificate,
			checked.Leaf.RawTBSCertificate) {
			return nil, errors.New("MTC representations differ in certificate body")
		}
		relativePattern, patternErr := transport.LandmarkGroupPattern(
			trust.CAID, trust.LogNumber, landmarkNumber)
		if patternErr != nil || !setGroupPattern(&checked, relativePattern) {
			return nil, errors.New("landmark MTC group pattern is invalid")
		}
		relativeCopy = &checked
	}

	available := []mtctls.Certificate{standaloneCopy}
	if relativeCopy != nil {
		// The relative path is preferred when the client trusts its landmark.
		available = []mtctls.Certificate{*relativeCopy, standaloneCopy}
	}
	server := &Server{
		httpServer: &http.Server{
			// Failed handshakes are reported by the metric callback. The
			// default HTTP logger includes remote addresses and ClientHello data.
			ErrorLog:          log.New(io.Discard, "", 0),
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      10 * time.Second,
			IdleTimeout:       30 * time.Second,
			MaxHeaderBytes:    8 << 10,
			Handler:           pageHandler(domain, bytes.Clone(page)),
		},
		onMetric: onMetric,
	}
	server.tlsConfig = &mtctls.Config{
		MinVersion:             mtctls.VersionTLS13,
		MaxVersion:             mtctls.VersionTLS13,
		NextProtos:             []string{"http/1.1"},
		SessionTicketsDisabled: true,
		Certificates:           available,
		GetConfigForClient: func(hello *mtctls.ClientHelloInfo) (*mtctls.Config, error) {
			if !matchesSNI(hello.ServerName, domain) ||
				!matchesStandalone(hello.RequestedTrustAnchorIDs, trust.CAID) &&
					(relativeCopy == nil || !matchesRelative(
						hello.RequestedTrustAnchorIDs, trust.CAID, trust.LogNumber,
						landmarkNumber, relativeCopy.TrustAnchorID)) {
				return nil, errors.New("MTC demo client requested no available identity")
			}
			return nil, nil
		},
		GetCertificate: func(hello *mtctls.ClientHelloInfo) (*mtctls.Certificate, error) {
			var selected *mtctls.Certificate
			representation := "standalone"
			if relativeCopy != nil && matchesRelative(
				hello.RequestedTrustAnchorIDs, trust.CAID, trust.LogNumber,
				landmarkNumber, relativeCopy.TrustAnchorID) {
				selected = relativeCopy
				representation = "landmark-relative"
			} else if matchesStandalone(hello.RequestedTrustAnchorIDs,
				trust.CAID) {
				selected = &standaloneCopy
			} else {
				return nil, errors.New("MTC demo client requested no available anchor")
			}
			if tracked, ok := hello.Conn.(*trackingConn); ok {
				tracked.setSelection(representation, len(selected.Certificate[0]))
			}
			return selected, nil
		},
	}
	return server, nil
}

func checkIdentity(domain string, cert mtctls.Certificate,
	trust certificate.Trust, expectedForm certificate.Representation,
) (mtctls.Certificate, error) {
	if len(cert.Certificate) == 0 || cert.PrivateKey == nil {
		return mtctls.Certificate{}, errors.New("MTC server identity is incomplete")
	}
	if expectedForm == certificate.RepresentationStandalone &&
		!bytes.Equal(cert.TrustAnchorID, trust.CAID) {
		return mtctls.Certificate{}, errors.New("standalone certificate has the wrong anchor")
	}
	form, err := certificate.ParseRepresentation(cert.Certificate[0], trust.Limits)
	if err != nil || expectedForm == certificate.RepresentationStandalone &&
		form != certificate.RepresentationStandalone {
		return mtctls.Certificate{}, errors.New("MTC certificate has the wrong representation")
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil || leaf.VerifyHostname(domain) != nil ||
		trust.Now.Before(leaf.NotBefore) || trust.Now.After(leaf.NotAfter) ||
		leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 ||
		!serverAuthUsage(leaf.ExtKeyUsage) {
		return mtctls.Certificate{}, errors.New("MTC certificate has the wrong name, usage or validity")
	}
	if err := checkChain(cert.Certificate[1:], trust); err != nil {
		return mtctls.Certificate{}, err
	}
	signer, ok := cert.PrivateKey.(crypto.Signer)
	if !ok {
		return mtctls.Certificate{}, errors.New("MTC server key cannot sign")
	}
	publicDER, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil || !bytes.Equal(publicDER, leaf.RawSubjectPublicKeyInfo) {
		return mtctls.Certificate{}, errors.New("MTC server key does not match certificate")
	}
	chain := make([][]byte, len(cert.Certificate))
	for index := range cert.Certificate {
		chain[index] = bytes.Clone(cert.Certificate[index])
	}
	cert.Certificate = chain
	cert.TrustAnchorID = bytes.Clone(cert.TrustAnchorID)
	cert.Leaf = leaf
	return cert, nil
}

func serverAuthUsage(usages []x509.ExtKeyUsage) bool {
	for _, usage := range usages {
		if usage == x509.ExtKeyUsageServerAuth {
			return true
		}
	}
	return false
}

func checkChain(chain [][]byte, trust certificate.Trust) error {
	if trust.Mode == certificate.TrustDirectKey {
		if len(chain) == 0 {
			return nil
		}
		return errors.New("direct-key MTC identity contains an unexpected chain")
	}
	expected := append([][]byte{trust.CACertificateDER}, trust.IntermediateDER...)
	if len(chain) != len(expected) {
		return errors.New("MTC certificate chain is incomplete")
	}
	for index := range chain {
		if !bytes.Equal(chain[index], expected[index]) {
			return errors.New("MTC certificate chain differs from trust policy")
		}
	}
	return nil
}

func hasAnchor(requested [][]byte, expected []byte) bool {
	for _, id := range requested {
		if bytes.Equal(id, expected) {
			return true
		}
	}
	return false
}

func setGroupPattern(cert *mtctls.Certificate, expected []byte) bool {
	if len(expected) == 0 || len(cert.TrustAnchorGroupPatterns) > 1 ||
		len(cert.TrustAnchorGroupPatterns) == 1 &&
			!bytes.Equal(cert.TrustAnchorGroupPatterns[0], expected) {
		return false
	}
	cert.TrustAnchorGroupPatterns = [][]byte{bytes.Clone(expected)}
	return true
}

func matchesStandalone(requested [][]byte, caID []byte) bool {
	if hasAnchor(requested, caID) {
		return true
	}
	for _, id := range requested {
		if _, _, ok := certificate.ParseLandmarkGroupID(caID, id); ok {
			return true
		}
	}
	return false
}

func matchesRelative(requested [][]byte, caID []byte, logNumber uint16,
	landmarkNumber uint64, relativeID []byte,
) bool {
	if hasAnchor(requested, relativeID) {
		return true
	}
	for _, id := range requested {
		log, latest, ok := certificate.ParseLandmarkGroupID(caID, id)
		if ok && log == uint64(logNumber) && latest >= landmarkNumber {
			return true
		}
	}
	return false
}

func matchesSNI(requested, domain string) bool {
	if net.ParseIP(domain) != nil && requested == "" {
		// TLS clients do not send an IP literal in the SNI extension.
		return true
	}
	return strings.EqualFold(requested, domain)
}

func pageHandler(domain string, page []byte) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; base-uri 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		host := r.Host
		if parsed, _, err := net.SplitHostPort(r.Host); err == nil {
			host = parsed
		}
		if !strings.EqualFold(host, domain) {
			http.Error(w, "incorrect host", http.StatusMisdirectedRequest)
			return
		}
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Length", strconv.Itoa(len(page)))
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			if _, err := w.Write(page); err != nil {
				log.Print("MTC demo response write failed")
			}
		}
	})
}

type trackingConn struct {
	net.Conn
	readBytes    atomic.Int64
	writtenBytes atomic.Int64
	selectionMu  sync.Mutex
	selection    string
	certBytes    int
}

func (c *trackingConn) Read(buffer []byte) (int, error) {
	count, err := c.Conn.Read(buffer)
	c.readBytes.Add(int64(count))
	return count, err
}

func (c *trackingConn) Write(buffer []byte) (int, error) {
	count, err := c.Conn.Write(buffer)
	c.writtenBytes.Add(int64(count))
	return count, err
}

func (c *trackingConn) setSelection(name string, certBytes int) {
	c.selectionMu.Lock()
	defer c.selectionMu.Unlock()
	c.selection = name
	c.certBytes = certBytes
}

func (c *trackingConn) selected() (string, int) {
	c.selectionMu.Lock()
	defer c.selectionMu.Unlock()
	return c.selection, c.certBytes
}

type measuredConn struct {
	*mtctls.Conn
	tracked  *trackingConn
	id       uint64
	onMetric func(HandshakeMetric)
	once     sync.Once
	err      error
}

func (c *measuredConn) handshake() error {
	c.once.Do(func() {
		start := time.Now()
		c.err = c.Conn.Handshake()
		name, certBytes := c.tracked.selected()
		if c.onMetric != nil {
			state := c.Conn.ConnectionState()
			c.onMetric(HandshakeMetric{
				Connection:              c.id,
				Representation:          name,
				Duration:                time.Since(start),
				BytesRead:               c.tracked.readBytes.Load(),
				BytesWritten:            c.tracked.writtenBytes.Load(),
				CertificateDERBytes:     certBytes,
				CertificateMessageBytes: state.LocalCertificateMessageBytes,
				HandshakeComplete:       state.HandshakeComplete,
				DidResume:               state.DidResume,
				TLSVersion:              state.Version,
				HelloRetryRequest:       state.HelloRetryRequest,
				Success:                 c.err == nil,
			})
		}
	})
	return c.err
}

func (c *measuredConn) Read(buffer []byte) (int, error) {
	if err := c.handshake(); err != nil {
		return 0, err
	}
	return c.Conn.Read(buffer)
}

func (c *measuredConn) Write(buffer []byte) (int, error) {
	if err := c.handshake(); err != nil {
		return 0, err
	}
	return c.Conn.Write(buffer)
}

type tlsListener struct {
	net.Listener
	server *Server
}

func (l *tlsListener) Accept() (net.Conn, error) {
	raw, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	tracked := &trackingConn{Conn: raw}
	return &measuredConn{
		Conn:     mtctls.Server(tracked, l.server.tlsConfig),
		tracked:  tracked,
		id:       l.server.nextID.Add(1),
		onMetric: l.server.onMetric,
	}, nil
}

// Serve handles at most 64 concurrent connections on the supplied listener.
// The caller must configure the listener address explicitly. It blocks until
// the listener fails or Shutdown is called; normal shutdown returns
// http.ErrServerClosed.
func (s *Server) Serve(listener net.Listener) error {
	if listener == nil {
		return errors.New("MTC demo listener is nil")
	}
	limited := netutil.LimitListener(listener, 64)
	return s.httpServer.Serve(&tlsListener{Listener: limited, server: s})
}

// Shutdown stops accepting connections and drains active handlers until ctx
// expires. The caller must treat an expiration as an incomplete shutdown.
func (s *Server) Shutdown(ctx context.Context) error {
	return s.httpServer.Shutdown(ctx)
}
