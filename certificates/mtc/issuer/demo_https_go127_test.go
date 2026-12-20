// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package issuer

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/demohttps"
	mtctls "github.com/BorealCryptosystems/bigfoot-ca/crypto/mtctls"
)

func testMTCApplicationSelection(t *testing.T, standaloneDER, relativeDER []byte,
	key ed25519.PrivateKey, trust certificate.Trust,
	subtree certificate.TrustedSubtree,
) {
	t.Helper()
	const domain = "example.test"
	trust.Now = time.Now().UTC()
	landmarkID, err := certificate.LandmarkTrustAnchorID(trust.CAID,
		trust.LogNumber, subtree.LandmarkNumber())
	if err != nil {
		t.Fatal(err)
	}
	groupID, err := certificate.LandmarkGroupID(trust.CAID,
		trust.LogNumber, subtree.LandmarkNumber())
	if err != nil {
		t.Fatal(err)
	}
	metrics := make(chan demohttps.HandshakeMetric, 16)
	server, err := demohttps.NewBoth(domain,
		mtctls.Certificate{
			Certificate:   [][]byte{standaloneDER},
			PrivateKey:    key,
			TrustAnchorID: trust.CAID,
		},
		mtctls.Certificate{
			Certificate:   [][]byte{relativeDER},
			PrivateKey:    key,
			TrustAnchorID: landmarkID,
		},
		subtree.LandmarkNumber(), trust, []byte("<h1>MTC</h1>"),
		func(metric demohttps.HandshakeMetric) { metrics <- metric })
	if err != nil {
		t.Fatal(err)
	}
	_, wrongKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := demohttps.NewBoth(domain,
		mtctls.Certificate{
			Certificate:   [][]byte{standaloneDER},
			PrivateKey:    wrongKey,
			TrustAnchorID: trust.CAID,
		},
		mtctls.Certificate{
			Certificate:   [][]byte{relativeDER},
			PrivateKey:    key,
			TrustAnchorID: landmarkID,
		},
		subtree.LandmarkNumber(), trust, []byte("<h1>MTC</h1>"), nil); err == nil {
		t.Fatal("server accepted a key mismatched with the MTC leaf")
	}
	if _, err := demohttps.NewBoth(domain,
		mtctls.Certificate{
			Certificate:   [][]byte{standaloneDER},
			PrivateKey:    key,
			TrustAnchorID: trust.CAID,
		},
		mtctls.Certificate{
			Certificate:              [][]byte{relativeDER},
			PrivateKey:               key,
			TrustAnchorID:            landmarkID,
			TrustAnchorGroupPatterns: [][]byte{{1, 1}},
		},
		subtree.LandmarkNumber(), trust, []byte("<h1>MTC</h1>"), nil); err == nil {
		t.Fatal("server accepted an unrelated landmark group pattern")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serveResult := make(chan error, 1)
	recordedListener := newClientHelloRecordingListener(listener)
	go func() { serveResult <- server.Serve(recordedListener) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := server.Shutdown(ctx); err != nil {
			t.Errorf("shutdown: %v", err)
		}
		if err := <-serveResult; err != nil && !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("serve: %v", err)
		}
	})

	request := func(ids [][]byte, serverName string,
		verify func(mtctls.ConnectionState) error,
		expectedDER []byte,
	) (int, error) {
		var conn *mtctls.Conn
		config := &mtctls.Config{
			MinVersion:              mtctls.VersionTLS13,
			MaxVersion:              mtctls.VersionTLS13,
			ServerName:              serverName,
			NextProtos:              []string{"http/1.1"},
			InsecureSkipVerify:      true,
			RequestedTrustAnchorIDs: ids,
			VerifyConnection:        verify,
		}
		dialer := &mtctls.Dialer{Config: config}
		transport := &http.Transport{
			DisableKeepAlives: true,
			DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				connected, err := dialer.DialContext(ctx, "tcp", listener.Addr().String())
				if err != nil {
					return nil, err
				}
				var ok bool
				conn, ok = connected.(*mtctls.Conn)
				if !ok {
					connected.Close()
					return nil, errors.New("MTC dialer did not return a TLS connection")
				}
				return connected, nil
			},
		}
		defer transport.CloseIdleConnections()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		httpRequest, err := http.NewRequestWithContext(ctx, http.MethodGet,
			"https://"+domain+"/", nil)
		if err != nil {
			return 0, err
		}
		response, err := (&http.Client{Transport: transport}).Do(httpRequest)
		if err != nil {
			return 0, err
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		if err != nil || response.StatusCode != http.StatusOK ||
			!bytes.Equal(body, []byte("<h1>MTC</h1>")) {
			return 0,
				errors.New("unexpected MTC demo HTTP response")
		}
		if conn == nil {
			return 0,
				errors.New("MTC response has no TLS connection")
		}
		state := conn.ConnectionState()
		if !state.HandshakeComplete || state.DidResume ||
			state.Version != mtctls.VersionTLS13 || state.HelloRetryRequest ||
			len(state.PeerCertificates) != 1 ||
			!bytes.Equal(state.PeerCertificates[0].Raw, expectedDER) {
			return 0,
				errors.New("unexpected MTC TLS state or peer DER")
		}
		local, ok := conn.LocalAddr().(*net.TCPAddr)
		if !ok || local.Port == 0 {
			return 0,
				errors.New("MTC TLS connection has no TCP local port")
		}
		return local.Port, nil
	}
	expectHello := func(expectedIDs [][]byte, present bool, name string,
		port int,
	) {
		t.Helper()
		select {
		case observation := <-recordedListener.observations:
			if observation.err != nil || observation.trustAnchorsPresent != present ||
				observation.serverName != name ||
				port != 0 && observation.port != port ||
				len(observation.requestedAnchorIDs) != len(expectedIDs) {
				t.Fatalf("unexpected ClientHello observation: present=%t name=%q port=%d error=%v",
					observation.trustAnchorsPresent, observation.serverName,
					observation.port, observation.err)
			}
			for i := range expectedIDs {
				if !bytes.Equal(observation.requestedAnchorIDs[i], expectedIDs[i]) {
					t.Fatalf("unexpected ClientHello trust anchor ID at %d", i)
				}
			}
		case <-time.After(5 * time.Second):
			t.Fatal("ClientHello was not observed")
		}
	}
	nextMetric := func() demohttps.HandshakeMetric {
		t.Helper()
		select {
		case metric := <-metrics:
			return metric
		case <-time.After(5 * time.Second):
			t.Fatal("server handshake metric was not observed")
			return demohttps.HandshakeMetric{}
		}
	}
	checkSuccess := func(metric demohttps.HandshakeMetric, representation string,
		der []byte,
	) {
		t.Helper()
		if !metric.Success || !metric.HandshakeComplete || metric.DidResume ||
			metric.TLSVersion != mtctls.VersionTLS13 || metric.HelloRetryRequest ||
			metric.Representation != representation ||
			metric.CertificateDERBytes != len(der) ||
			metric.CertificateMessageBytes != 17+len(der) ||
			metric.BytesRead <= 0 ||
			metric.BytesWritten <= int64(metric.CertificateMessageBytes) ||
			metric.Duration <= 0 {
			t.Fatalf("unexpected MTC TLS metric: %+v", metric)
		}
	}
	checkServerRefusal := func(metric demohttps.HandshakeMetric) {
		t.Helper()
		if metric.Success || metric.HandshakeComplete ||
			metric.Representation != "" || metric.CertificateMessageBytes != 0 {
			t.Fatalf("server refusal misattributed: %+v", metric)
		}
	}
	remoteRefusal := func(err error) bool {
		var networkError *net.OpError
		return errors.As(err, &networkError) && networkError.Op == "remote error"
	}
	standaloneVerify := func(state mtctls.ConnectionState) error {
		return certificate.VerifyTLSStandalonePeer(state, trust)
	}
	relativeVerify := func(state mtctls.ConnectionState) error {
		return certificate.VerifyTLSLandmarkRelativePeer(state, trust, subtree)
	}
	// Compare the ClientHello against independent wire vectors for boreal-mtc-09.
	caIDWire := []byte{0x84, 0x93, 0x74, 1, 2, 1, 1, 1}
	landmarkIDWire := []byte{0x84, 0x93, 0x74, 1, 2, 1, 1, 1, 1, 1, 1}
	groupIDWire := []byte{0x84, 0x93, 0x74, 1, 2, 1, 1, 1, 2, 1, 1}
	if !bytes.Equal(trust.CAID, caIDWire) ||
		!bytes.Equal(landmarkID, landmarkIDWire) ||
		!bytes.Equal(groupID, groupIDWire) {
		t.Fatal("fixture IDs differ from MTC-09 OID encodings")
	}

	firstPort, err := request([][]byte{trust.CAID}, domain,
		standaloneVerify, standaloneDER)
	if err != nil {
		t.Fatalf("standalone HTTPS: %v", err)
	}
	expectHello([][]byte{caIDWire}, true, domain, firstPort)
	first := nextMetric()
	checkSuccess(first, "standalone", standaloneDER)

	secondPort, err := request([][]byte{landmarkID}, domain,
		relativeVerify, relativeDER)
	if err != nil {
		t.Fatalf("landmark-relative HTTPS: %v", err)
	}
	expectHello([][]byte{landmarkIDWire}, true, domain, secondPort)
	second := nextMetric()
	checkSuccess(second, "landmark-relative", relativeDER)
	if firstPort == secondPort || first.Connection == second.Connection ||
		first.CertificateMessageBytes <= second.CertificateMessageBytes {
		t.Fatalf("standalone and relative were not distinct full handshakes: %+v, %+v",
			first, second)
	}
	t.Logf("MTC TLS Certificate bytes: standalone=%d landmark-relative=%d; DER bytes: standalone=%d landmark-relative=%d",
		first.CertificateMessageBytes, second.CertificateMessageBytes,
		first.CertificateDERBytes, second.CertificateDERBytes)

	thirdPort, err := request([][]byte{trust.CAID, landmarkID}, domain,
		relativeVerify, relativeDER)
	if err != nil {
		t.Fatalf("landmark preference HTTPS: %v", err)
	}
	expectHello([][]byte{caIDWire, landmarkIDWire}, true, domain, thirdPort)
	third := nextMetric()
	checkSuccess(third, "landmark-relative", relativeDER)

	fourthPort, err := request([][]byte{groupID}, domain,
		relativeVerify, relativeDER)
	if err != nil {
		t.Fatalf("group-only landmark HTTPS: %v", err)
	}
	expectHello([][]byte{groupIDWire}, true, domain, fourthPort)
	fourth := nextMetric()
	checkSuccess(fourth, "landmark-relative", relativeDER)
	if third.Connection == fourth.Connection || thirdPort == fourthPort {
		t.Fatal("landmark group reused the previous TLS connection")
	}

	// The mirror cosigns the log but cannot identify the standalone issuer.
	wrongID := []byte{0x84, 0x93, 0x74, 1, 2, 1, 2, 1}
	_, err = request([][]byte{wrongID}, domain, standaloneVerify, nil)
	if !remoteRefusal(err) {
		t.Fatalf("unknown trust anchor did not cause a remote refusal: %v", err)
	}
	expectHello([][]byte{wrongID}, true, domain, 0)
	checkServerRefusal(nextMetric())

	_, err = request(nil, domain, standaloneVerify, nil)
	if !remoteRefusal(err) {
		t.Fatalf("missing trust anchor did not cause a remote refusal: %v", err)
	}
	expectHello(nil, false, domain, 0)
	checkServerRefusal(nextMetric())

	const wrongName = "wrong.example.test"
	_, err = request([][]byte{trust.CAID}, wrongName,
		standaloneVerify, nil)
	if !remoteRefusal(err) {
		t.Fatalf("incorrect SNI did not cause a remote refusal: %v", err)
	}
	expectHello([][]byte{caIDWire}, true, wrongName, 0)
	checkServerRefusal(nextMetric())

	_, err = request([][]byte{landmarkID}, domain,
		func(state mtctls.ConnectionState) error {
			return certificate.VerifyTLSLandmarkRelativePeer(state, trust,
				certificate.TrustedSubtree{})
		}, nil)
	if !errors.Is(err, certificate.ErrCertificate) {
		t.Fatalf("unapproved landmark was not rejected after Certificate: %v", err)
	}
	expectHello([][]byte{landmarkIDWire}, true, domain, 0)
	failedRelative := nextMetric()
	if failedRelative.Success || failedRelative.HandshakeComplete ||
		failedRelative.Representation != "landmark-relative" ||
		failedRelative.CertificateMessageBytes == 0 {
		t.Fatalf("failed MTC handshake counted as a success: %+v", failedRelative)
	}
	select {
	case extra := <-metrics:
		t.Fatalf("unexpected extra handshake metric: %+v", extra)
	default:
	}
}
