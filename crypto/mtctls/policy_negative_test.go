// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.
// Copyright 2026 BorealCryptosystems. All rights reserved.

package tls

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hpke"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/cryptobyte"
)

func setQualificationPolicy(t *testing.T, kex, auth string) {
	t.Helper()
	previousKEX, previousAuth := kexPolicy, authPolicy
	kexPolicy, authPolicy = kex, auth
	t.Cleanup(func() {
		kexPolicy, authPolicy = previousKEX, previousAuth
	})
}

func qualificationECHKey(t *testing.T, id uint8, kem hpke.KEM) EncryptedClientHelloKey {
	t.Helper()
	private, err := kem.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	privateBytes, err := private.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	var builder cryptobyte.Builder
	builder.AddUint16(extensionEncryptedClientHello)
	builder.AddUint16LengthPrefixed(func(config *cryptobyte.Builder) {
		config.AddUint8(id)
		config.AddUint16(kem.ID())
		config.AddUint16LengthPrefixed(func(key *cryptobyte.Builder) {
			key.AddBytes(private.PublicKey().Bytes())
		})
		config.AddUint16LengthPrefixed(func(suites *cryptobyte.Builder) {
			suites.AddUint16(1) // HKDF-SHA256
			suites.AddUint16(1) // AES-128-GCM
		})
		config.AddUint8(32)
		config.AddUint8LengthPrefixed(func(name *cryptobyte.Builder) {
			name.AddBytes([]byte("public.example"))
		})
		config.AddUint16(0) // No extensions.
	})
	return EncryptedClientHelloKey{
		Config:      builder.BytesOrPanic(),
		PrivateKey:  privateBytes,
		SendAsRetry: true,
	}
}

func qualificationECHList(keys ...EncryptedClientHelloKey) []byte {
	var builder cryptobyte.Builder
	builder.AddUint16LengthPrefixed(func(list *cryptobyte.Builder) {
		for _, key := range keys {
			list.AddBytes(key.Config)
		}
	})
	return builder.BytesOrPanic()
}

func qualificationECHOuter(t *testing.T, config *Config) *clientHelloMsg {
	t.Helper()
	clientRaw, serverRaw := net.Pipe()
	defer clientRaw.Close()
	defer serverRaw.Close()
	deadline := time.Now().Add(10 * time.Second)
	clientRaw.SetDeadline(deadline)
	serverRaw.SetDeadline(deadline)
	clientResult := make(chan error, 1)
	go func() {
		clientResult <- Client(clientRaw, config).Handshake()
	}()
	var header [recordHeaderLen]byte
	if _, err := io.ReadFull(serverRaw, header[:]); err != nil {
		t.Fatal(err)
	}
	record := make([]byte, int(header[3])<<8|int(header[4]))
	if _, err := io.ReadFull(serverRaw, record); err != nil {
		t.Fatal(err)
	}
	clientRaw.Close()
	<-clientResult
	outer := new(clientHelloMsg)
	if !outer.unmarshal(record) {
		t.Fatal("client sent an invalid ClientHello")
	}
	return outer
}

func TestPolicyECHRejectsDisallowedKEM(t *testing.T) {
	setQualificationPolicy(t, "all", "all")
	classical := qualificationECHKey(t, 1, hpke.DHKEM(ecdh.X25519()))
	postQuantum := qualificationECHKey(t, 2, hpke.MLKEM768())
	list := qualificationECHList(classical, postQuantum)
	parsed, err := parseECHConfigList(list)
	if err != nil {
		t.Fatal(err)
	}
	selected, _, _, _ := pickECHConfig(parsed)
	if selected == nil || selected.KemID != classicalKEMID() {
		t.Fatal("unrestricted ECH did not select the first valid classical config")
	}
	outer := qualificationECHOuter(t, &Config{
		ServerName:                     "private.example",
		EncryptedClientHelloConfigList: qualificationECHList(classical),
	})
	server := Server(nil, &Config{})
	inner, context, err := server.processECHClientHello(outer, []EncryptedClientHelloKey{classical})
	if err != nil || inner == outer || context == nil || !server.echAccepted {
		t.Fatalf("unrestricted server ECH: accepted=%v error=%v", server.echAccepted, err)
	}

	kexPolicy = "pq"
	selected, _, _, _ = pickECHConfig(parsed)
	if selected == nil || selected.KemID != postQuantumKEMID() {
		t.Fatal("strict ECH did not skip the classical config")
	}
	retry, err := buildRetryConfigList([]EncryptedClientHelloKey{
		{Config: []byte{1, 2, 3}, SendAsRetry: true},
		classical,
		postQuantum,
	})
	if err != nil || !bytes.Equal(retry, qualificationECHList(postQuantum)) {
		t.Fatalf("strict ECH retry advertises a forbidden or malformed config: %v", err)
	}
	server = Server(nil, &Config{})
	inner, context, err = server.processECHClientHello(outer, []EncryptedClientHelloKey{classical})
	if err != nil || inner != outer || context != nil || server.echAccepted {
		t.Fatalf("strict server accepted a classical ECH KEM: accepted=%v error=%v", server.echAccepted, err)
	}
	certificates, roots := testTrustAnchorCertificates(t)
	state, err := qualificationHandshake(t, &Config{
		RootCAs:                        roots,
		ServerName:                     "localhost",
		MinVersion:                     VersionTLS13,
		EncryptedClientHelloConfigList: qualificationECHList(postQuantum),
	}, &Config{
		Certificates:             certificates,
		MinVersion:               VersionTLS13,
		EncryptedClientHelloKeys: []EncryptedClientHelloKey{postQuantum},
	})
	if err != nil || !state.ECHAccepted {
		t.Fatalf("permitted PQ ECH handshake: accepted=%v error=%v", state.ECHAccepted, err)
	}
	if _, err := parseECHConfigList([]byte{0, 1, 0}); err == nil {
		t.Fatal("malformed ECH config list was accepted")
	}
}

func classicalKEMID() uint16   { return hpke.DHKEM(ecdh.X25519()).ID() }
func postQuantumKEMID() uint16 { return hpke.MLKEM768().ID() }

func qualificationServerCertificate(t *testing.T, rootCurve elliptic.Curve) (Certificate, *x509.CertPool) {
	t.Helper()
	rootKey, err := ecdsa.GenerateKey(rootCurve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	rootTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "policy test root"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate,
		rootTemplate, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{
			x509.ExtKeyUsageServerAuth,
			x509.ExtKeyUsageClientAuth,
		},
		DNSNames: []string{"localhost"},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate,
		root, &leafKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	return Certificate{
		Certificate: [][]byte{leafDER, rootDER},
		PrivateKey:  leafKey,
	}, roots
}

func qualificationHandshake(t *testing.T, clientConfig, serverConfig *Config) (ConnectionState, error) {
	client, _, err := qualificationHandshakeStates(t, clientConfig, serverConfig)
	return client, err
}

func qualificationHandshakeStates(t *testing.T, clientConfig, serverConfig *Config) (ConnectionState, ConnectionState, error) {
	t.Helper()
	serverRaw, clientRaw := net.Pipe()
	defer serverRaw.Close()
	defer clientRaw.Close()
	deadline := time.Now().Add(10 * time.Second)
	serverRaw.SetDeadline(deadline)
	clientRaw.SetDeadline(deadline)
	server := Server(serverRaw, serverConfig)
	client := Client(clientRaw, clientConfig)
	serverResult := make(chan error, 1)
	go func() {
		err := server.Handshake()
		if err == nil {
			_, err = server.Write([]byte{0x42})
		}
		serverResult <- err
	}()
	clientErr := client.Handshake()
	if clientErr == nil {
		var marker [1]byte
		_, clientErr = io.ReadFull(client, marker[:])
		if clientErr == nil && marker[0] != 0x42 {
			clientErr = io.ErrUnexpectedEOF
		}
	}
	state := client.ConnectionState()
	clientRaw.Close()
	serverRaw.Close()
	serverErr := <-serverResult
	serverState := server.ConnectionState()
	if clientErr != nil {
		return state, serverState, clientErr
	}
	return state, serverState, serverErr
}

func TestPolicyRejectsForbiddenIntermediate(t *testing.T) {
	setQualificationPolicy(t, "all", "no256ecc")
	for _, tc := range []struct {
		name       string
		rootCurve  elliptic.Curve
		wantAccept bool
	}{
		{"P-256 root", elliptic.P256(), false},
		{"P-384 root", elliptic.P384(), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			certificate, roots := qualificationServerCertificate(t, tc.rootCurve)
			state, err := qualificationHandshake(t, &Config{
				RootCAs:    roots,
				ServerName: "localhost",
				MinVersion: VersionTLS13,
			}, &Config{
				Certificates: []Certificate{certificate},
				MinVersion:   VersionTLS13,
			})
			if (err == nil) != tc.wantAccept {
				t.Fatalf("chain policy result: %v", err)
			}
			if tc.wantAccept && len(state.VerifiedChains) == 0 {
				t.Fatal("allowed chain was not verified")
			}
			if !tc.wantAccept && !strings.Contains(err.Error(), "tlsauth=no256ecc") {
				t.Fatalf("chain failed for a reason other than TLS policy: %v", err)
			}
		})
	}
}

func TestPolicySessionFiltersChainsAndKEX(t *testing.T) {
	setQualificationPolicy(t, "no256ecc", "no256ecc")
	allowed := &x509.Certificate{PublicKey: &ecdsa.PublicKey{Curve: elliptic.P384()}}
	forbidden := &x509.Certificate{PublicKey: &ecdsa.PublicKey{Curve: elliptic.P256()}}
	session := &SessionState{
		peerCertificates: []*x509.Certificate{allowed},
		verifiedChains: [][]*x509.Certificate{
			{allowed, forbidden},
			{allowed, allowed},
		},
	}
	filtered := authPolicySession(session)
	if filtered == nil || len(filtered.verifiedChains) != 1 ||
		len(session.verifiedChains) != 2 {
		t.Fatal("cached session chain filter failed or mutated the shared cache")
	}
	if authPolicySession(&SessionState{
		peerCertificates: []*x509.Certificate{allowed},
		verifiedChains:   [][]*x509.Certificate{{allowed, forbidden}},
	}) != nil {
		t.Fatal("cached session with only a forbidden chain remained eligible")
	}
	if kexPolicyAllowsSession(VersionTLS12, CurveP256) ||
		!kexPolicyAllowsSession(VersionTLS12, CurveP384) ||
		!kexPolicyAllowsSession(VersionTLS13, CurveP256) {
		t.Fatal("cached session key-exchange policy decision is inconsistent")
	}
}

func TestPolicyRejectsCachedTLS12Exchange(t *testing.T) {
	setQualificationPolicy(t, "all", "all")
	certificate, roots := qualificationServerCertificate(t, elliptic.P384())
	cache := &qualificationSessionCache{
		ClientSessionCache: NewLRUClientSessionCache(4),
	}
	clientConfig := &Config{
		RootCAs:            roots,
		ServerName:         "localhost",
		ClientSessionCache: cache,
		MinVersion:         VersionTLS12,
		MaxVersion:         VersionTLS12,
		CurvePreferences:   []CurveID{CurveP256},
	}
	serverConfig := &Config{
		Certificates:     []Certificate{certificate},
		MinVersion:       VersionTLS12,
		MaxVersion:       VersionTLS12,
		CurvePreferences: []CurveID{CurveP256},
	}
	for i := 0; i < 2; i++ {
		state, err := qualificationHandshake(t, clientConfig, serverConfig)
		if err != nil || state.DidResume != (i == 1) {
			t.Fatalf("TLS 1.2 control handshake %d: resumed=%v error=%v", i, state.DidResume, err)
		}
	}
	if cache.putCount() == 0 {
		t.Fatal("TLS 1.2 control did not cache a real ticket")
	}
	kexPolicy = "no256ecc"
	clientConfig.CurvePreferences = []CurveID{CurveP384}
	serverConfig.CurvePreferences = []CurveID{CurveP384}
	state, err := qualificationHandshake(t, clientConfig, serverConfig)
	if err != nil || state.DidResume {
		t.Fatalf("TLS 1.2 resumed a forbidden P-256 exchange: resumed=%v error=%v", state.DidResume, err)
	}
}

func qualificationAddRoot(t *testing.T, roots *x509.CertPool, certificate Certificate) {
	t.Helper()
	root, err := x509.ParseCertificate(certificate.Certificate[1])
	if err != nil {
		t.Fatal(err)
	}
	roots.AddCert(root)
}

func qualificationRequireP384Chain(t *testing.T, chains [][]*x509.Certificate) {
	t.Helper()
	if len(chains) == 0 || len(chains[0]) == 0 {
		t.Fatal("handshake did not retain a verified chain")
	}
	root := chains[0][len(chains[0])-1]
	key, ok := root.PublicKey.(*ecdsa.PublicKey)
	if !ok || key.Curve.Params().Name != elliptic.P384().Params().Name {
		t.Fatalf("handshake retained a forbidden root: %v", root.Subject)
	}
}

func TestPolicyRejectsCachedServerAuthentication(t *testing.T) {
	setQualificationPolicy(t, "all", "all")
	forbidden, roots := qualificationServerCertificate(t, elliptic.P256())
	allowed, _ := qualificationServerCertificate(t, elliptic.P384())
	roots = roots.Clone()
	qualificationAddRoot(t, roots, allowed)
	cache := NewLRUClientSessionCache(4)
	clientConfig := &Config{
		RootCAs:            roots,
		ServerName:         "localhost",
		ClientSessionCache: cache,
		MinVersion:         VersionTLS12,
		MaxVersion:         VersionTLS12,
		CurvePreferences:   []CurveID{CurveP384},
	}
	serverConfig := &Config{
		Certificates:     []Certificate{forbidden},
		MinVersion:       VersionTLS12,
		MaxVersion:       VersionTLS12,
		CurvePreferences: []CurveID{CurveP384},
	}
	for i := 0; i < 2; i++ {
		state, err := qualificationHandshake(t, clientConfig, serverConfig)
		if err != nil || state.DidResume != (i == 1) {
			t.Fatalf("cached server certificate control %d: resumed=%v error=%v", i, state.DidResume, err)
		}
	}
	authPolicy = "no256ecc"
	state, err := qualificationHandshake(t, clientConfig, serverConfig)
	if err == nil || state.DidResume || !strings.Contains(err.Error(), "tlsauth=no256ecc") {
		t.Fatalf("forbidden server chain resumed or failed for another reason: resumed=%v error=%v", state.DidResume, err)
	}
	serverConfig.Certificates = []Certificate{allowed}
	for i := 0; i < 2; i++ {
		state, err = qualificationHandshake(t, clientConfig, serverConfig)
		if err != nil || state.DidResume != (i == 1) {
			t.Fatalf("allowed server certificate control %d: resumed=%v error=%v", i, state.DidResume, err)
		}
		qualificationRequireP384Chain(t, state.VerifiedChains)
	}
}

func TestPolicyRejectsCachedClientAuthentication(t *testing.T) {
	setQualificationPolicy(t, "all", "all")
	serverCertificate, serverRoots := qualificationServerCertificate(t, elliptic.P384())
	forbiddenClient, clientRoots := qualificationServerCertificate(t, elliptic.P256())
	allowedClient, _ := qualificationServerCertificate(t, elliptic.P384())
	clientRoots = clientRoots.Clone()
	qualificationAddRoot(t, clientRoots, allowedClient)
	clientConfig := &Config{
		Certificates:       []Certificate{forbiddenClient},
		RootCAs:            serverRoots,
		ServerName:         "localhost",
		ClientSessionCache: NewLRUClientSessionCache(4),
		MinVersion:         VersionTLS12,
		MaxVersion:         VersionTLS12,
		CurvePreferences:   []CurveID{CurveP384},
	}
	serverConfig := &Config{
		Certificates:     []Certificate{serverCertificate},
		ClientAuth:       RequireAndVerifyClientCert,
		ClientCAs:        clientRoots,
		MinVersion:       VersionTLS12,
		MaxVersion:       VersionTLS12,
		CurvePreferences: []CurveID{CurveP384},
	}
	for i := 0; i < 2; i++ {
		client, server, err := qualificationHandshakeStates(t, clientConfig, serverConfig)
		if err != nil || client.DidResume != (i == 1) || server.DidResume != (i == 1) {
			t.Fatalf("cached client certificate control %d: client=%v server=%v error=%v",
				i, client.DidResume, server.DidResume, err)
		}
	}
	authPolicy = "no256ecc"
	client, server, err := qualificationHandshakeStates(t, clientConfig, serverConfig)
	if err == nil || client.DidResume || server.DidResume {
		t.Fatalf("forbidden client chain resumed: client=%v server=%v error=%v",
			client.DidResume, server.DidResume, err)
	}
	clientConfig.Certificates = []Certificate{allowedClient}
	for i := 0; i < 2; i++ {
		client, server, err = qualificationHandshakeStates(t, clientConfig, serverConfig)
		if err != nil || client.DidResume != (i == 1) || server.DidResume != (i == 1) {
			t.Fatalf("allowed client certificate control %d: client=%v server=%v error=%v",
				i, client.DidResume, server.DidResume, err)
		}
		qualificationRequireP384Chain(t, server.VerifiedChains)
	}
}

type qualificationSessionCache struct {
	ClientSessionCache
	mu   sync.Mutex
	puts int
}

func (cache *qualificationSessionCache) Put(key string, state *ClientSessionState) {
	cache.mu.Lock()
	if state != nil {
		cache.puts++
	}
	cache.mu.Unlock()
	cache.ClientSessionCache.Put(key, state)
}

func (cache *qualificationSessionCache) putCount() int {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	return cache.puts
}

func TestTrustAnchorHandshakesCannotResume(t *testing.T) {
	setQualificationPolicy(t, "all", "all")
	certificates, roots := testTrustAnchorCertificates(t)
	cache := &qualificationSessionCache{
		ClientSessionCache: NewLRUClientSessionCache(4),
	}
	serverConfig := &Config{
		Certificates: certificates,
		MinVersion:   VersionTLS13,
		MaxVersion:   VersionTLS13,
	}
	clientConfig := &Config{
		RootCAs:                 roots,
		ServerName:              "localhost",
		ClientSessionCache:      cache,
		MinVersion:              VersionTLS13,
		MaxVersion:              VersionTLS13,
		RequestedTrustAnchorIDs: [][]byte{{0x2a}},
	}
	for i, id := range []byte{0x2a, 0x2b, 0x2a} {
		clientConfig.RequestedTrustAnchorIDs = [][]byte{{id}}
		state, err := qualificationHandshake(t, clientConfig, serverConfig)
		if err != nil || state.DidResume || !state.PeerTrustAnchorMatched ||
			len(state.PeerCertificates) == 0 ||
			state.PeerCertificates[0].SerialNumber.Int64() != int64(2+i%2) {
			t.Fatalf("MTC handshake %d resumed or selected wrong path: state=%v error=%v", i, state.DidResume, err)
		}
	}
	if cache.putCount() != 0 {
		t.Fatalf("MTC handshakes cached %d resumable sessions", cache.putCount())
	}
	clientConfig.RequestedTrustAnchorIDs = nil
	for i := 0; i < 2; i++ {
		state, err := qualificationHandshake(t, clientConfig, serverConfig)
		if err != nil {
			t.Fatalf("generic handshake %d: %v", i, err)
		}
		if i == 1 && !state.DidResume {
			t.Fatal("generic TLS control did not resume with the shared cache")
		}
	}
	if cache.putCount() == 0 {
		t.Fatal("generic TLS control never received a session ticket")
	}
}
