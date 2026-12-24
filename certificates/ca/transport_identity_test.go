package ca

import (
	"crypto/tls"
	"errors"
	"net/http"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/minica"
)

func TestTransportIdentityScope(t *testing.T) {
	mini, err := minica.New()
	if err != nil {
		t.Fatal(err)
	}
	pair := tls.Certificate{Certificate: [][]byte{mini.Intermediate.Raw}, PrivateKey: mini.Signer}
	const target = "https://localhost:9443/acme/accounts/directory"
	shared := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	configured := func(endpoint string, opts ...ClientOption) (*Client, error) {
		return NewClient(endpoint, append([]ClientOption{WithNoDefaultIdentity(), WithTransport(shared), WithTransportIdentity(target, pair)}, opts...)...)
	}
	c, err := configured(target)
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseIdleConnections()
	if len(shared.TLSClientConfig.Certificates) != 0 {
		t.Fatal("client identity leaked to shared pool")
	}
	if _, ok := c.client.GetTransport().(*originTransport); !ok {
		t.Fatal("missing origin guard")
	}
	for _, url := range []string{"https://localhost:9444", "http://localhost:9443", "https://example.invalid:9443", "https://user@localhost:9443"} {
		if _, err := configured(url); err == nil {
			t.Fatalf("accepted %s", url)
		}
		request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.client.GetTransport().RoundTrip(request); !errors.Is(err, errIdentityOrigin) {
			t.Fatalf("request escaped origin check: %v", err)
		}
	}
	for _, conflict := range []ClientOption{WithCertificate(pair), WithNoDefaultIdentity(), WithTransportIdentity(target, pair)} {
		if _, err := configured(target, conflict); err == nil {
			t.Fatal("conflicting TLS identity accepted")
		}
	}
	shared.TLSClientConfig.InsecureSkipVerify = true // refusal case, no request
	if _, err := configured(target); err == nil {
		t.Fatal("insecure server accepted")
	}
}
