package certificate

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/smallstep/assert"
)

func TestTrimURL(t *testing.T) {
	type newTest struct {
		input, host string
		isURL       bool
		err         error
	}
	tests := map[string]newTest{
		"true-http":      {"https://smallstep.com", "smallstep.com:443", true, nil},
		"true-tcp":       {"tcp://smallstep.com:8080", "smallstep.com:8080", true, nil},
		"true-tls":       {"tls://smallstep.com/onboarding", "smallstep.com:443", true, nil},
		"false":          {"./certs/root_ca.crt", "", false, nil},
		"false-err":      {"https://google.com hello", "", false, errors.New("error parsing URL 'https://google.com hello'")},
		"true-http-case": {"hTtPs://sMaLlStEp.cOm", "sMaLlStEp.cOm:443", true, nil},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			host, isURL, err := trimURL(tc.input)
			assert.Equals(t, tc.host, host)
			assert.Equals(t, tc.isURL, isURL)
			if err != nil {
				if assert.NotNil(t, tc.err) {
					assert.HasPrefix(t, err.Error(), tc.err.Error())
				}
			} else {
				assert.Nil(t, tc.err)
			}
		})
	}
}

func TestGetPeerCertificateServerName(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serverName := "local.test"
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: serverName},
		DNSNames:     []string{serverName, "localhost"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template,
		key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	rootFile := filepath.Join(t.TempDir(), "root.pem")
	if err := os.WriteFile(rootFile, pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: der,
	}), 0600); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter,
		*http.Request,
	) {
	}))
	seenSNI := make(chan string, 5)
	server.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			seenSNI <- hello.ServerName
			if hello.ServerName != serverName && hello.ServerName != "localhost" {
				return nil, errors.New("unexpected SNI")
			}
			return &tls.Certificate{
				Certificate: [][]byte{der}, PrivateKey: key, Leaf: certificate,
			}, nil
		},
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	addr := server.Listener.Addr().String()
	host, port, err := net.SplitHostPort(addr)
	if err != nil ||
		net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
		t.Fatalf("TLS test listener is not loopback: %q: %v", addr, err)
	}
	checkSNI := func(t *testing.T, want string) {
		t.Helper()
		select {
		case got := <-seenSNI:
			if got != want {
				t.Fatalf("TLS peer received SNI %q, want %q", got, want)
			}
		case <-time.After(time.Second):
			t.Fatal("TLS peer did not receive ClientHello")
		}
	}

	t.Run("matching SNI and trusted certificate", func(t *testing.T) {
		certs, err := getPeerCertificates(addr, serverName, rootFile, false)
		checkSNI(t, serverName)
		if err != nil {
			t.Fatal(err)
		}
		if len(certs) != 1 || !certs[0].Equal(certificate) {
			t.Fatalf("unexpected peer certificate count or identity: %d", len(certs))
		}
	})
	t.Run("host name infers SNI", func(t *testing.T) {
		certs, err := getPeerCertificates(net.JoinHostPort("localhost", port),
			"", rootFile, false)
		checkSNI(t, "localhost")
		if err != nil {
			t.Fatal(err)
		}
		if len(certs) != 1 || !certs[0].Equal(certificate) {
			t.Fatalf("unexpected peer certificate count or identity: %d", len(certs))
		}
	})
	t.Run("absent SNI", func(t *testing.T) {
		if _, err := getPeerCertificates(addr, "", rootFile, false); err == nil {
			t.Fatal("verified TLS connection accepted without a server name")
		}
	})
	t.Run("wrong SNI", func(t *testing.T) {
		_, err := getPeerCertificates(addr, "other.test", rootFile, false)
		checkSNI(t, "other.test")
		if err == nil {
			t.Fatal("TLS peer accepted an unexpected SNI")
		}
	})
	t.Run("untrusted certificate", func(t *testing.T) {
		_, err := getPeerCertificates(addr, serverName, "", false)
		checkSNI(t, serverName)
		if err == nil {
			t.Fatal("untrusted local certificate was accepted")
		}
	})
}
