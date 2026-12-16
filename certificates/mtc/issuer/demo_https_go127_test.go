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
	staleGroupID, err := certificate.LandmarkGroupID(trust.CAID,
		trust.LogNumber, subtree.LandmarkNumber()-1)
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
	go func() { serveResult <- server.Serve(listener) }()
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
		verify func(mtctls.ConnectionState) error) error {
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
				return dialer.DialContext(ctx, "tcp", listener.Addr().String())
			},
		}
		defer transport.CloseIdleConnections()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		httpRequest, err := http.NewRequestWithContext(ctx, http.MethodGet,
			"https://"+domain+"/", nil)
		if err != nil {
			return err
		}
		response, err := (&http.Client{Transport: transport}).Do(httpRequest)
		if err != nil {
			return err
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		if err != nil || response.StatusCode != http.StatusOK ||
			!bytes.Equal(body, []byte("<h1>MTC</h1>")) {
			return errors.New("unexpected MTC demo HTTP response")
		}
		return nil
	}
	if err := request([][]byte{trust.CAID}, domain,
		func(state mtctls.ConnectionState) error {
			return certificate.VerifyTLSStandalonePeer(state, trust)
		}); err != nil {
		t.Fatalf("standalone HTTPS: %v", err)
	}
	if err := request([][]byte{landmarkID}, domain,
		func(state mtctls.ConnectionState) error {
			return certificate.VerifyTLSLandmarkRelativePeer(state, trust, subtree)
		}); err != nil {
		t.Fatalf("landmark-relative HTTPS: %v", err)
	}
	if err := request([][]byte{trust.CAID, landmarkID}, domain,
		func(state mtctls.ConnectionState) error {
			return certificate.VerifyTLSLandmarkRelativePeer(state, trust, subtree)
		}); err != nil {
		t.Fatalf("landmark preference HTTPS: %v", err)
	}
	if err := request([][]byte{groupID}, domain,
		func(state mtctls.ConnectionState) error {
			return certificate.VerifyTLSLandmarkRelativePeer(state, trust, subtree)
		}); err != nil {
		t.Fatalf("group-only landmark HTTPS: %v", err)
	}
	if err := request([][]byte{staleGroupID}, domain,
		func(state mtctls.ConnectionState) error {
			return certificate.VerifyTLSStandalonePeer(state, trust)
		}); err != nil {
		t.Fatalf("stale group standalone HTTPS: %v", err)
	}
	first, second, third, fourth, fifth := <-metrics, <-metrics, <-metrics,
		<-metrics, <-metrics
	if !first.Success || !second.Success || first.Connection == second.Connection ||
		first.Representation != "standalone" ||
		second.Representation != "landmark-relative" ||
		first.CertificateDERBytes != len(standaloneDER) ||
		second.CertificateDERBytes != len(relativeDER) ||
		first.BytesRead == 0 || second.BytesWritten == 0 {
		t.Fatalf("unexpected TLS selection metrics: %+v, %+v", first, second)
	}
	if !third.Success || third.Connection == second.Connection ||
		third.Representation != "landmark-relative" {
		t.Fatalf("landmark identity not preferred: %+v", third)
	}
	if !fourth.Success || fourth.Representation != "landmark-relative" ||
		fourth.Connection == third.Connection ||
		!fifth.Success || fifth.Representation != "standalone" ||
		fifth.Connection == fourth.Connection {
		t.Fatalf("group selection failed: %+v, %+v", fourth, fifth)
	}
	wrongID := bytes.Clone(trust.CAID)
	wrongID[len(wrongID)-1] ^= 1
	if err := request([][]byte{wrongID}, domain, nil); err == nil {
		t.Fatal("unknown trust anchor accepted")
	}
	if err := request(nil, domain, nil); err == nil {
		t.Fatal("missing trust anchor accepted")
	}
	if err := request([][]byte{trust.CAID}, "wrong.example.test", nil); err == nil {
		t.Fatal("incorrect SNI accepted")
	}
}
