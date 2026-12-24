package ca

import (
	"crypto/tls"
	"errors"
	"net/http"
	"net/url"
	"strings"
)

// WithTransportIdentity authorizes an explicit mTLS pair only for the selected
// HTTPS origin. It is independent of the account key or request signature.
// The caller must supply the trusted endpoint, never a link from a response.
func WithTransportIdentity(endpoint string, pair tls.Certificate) ClientOption {
	return func(o *clientOptions) error {
		origin, err := transportOrigin(endpoint)
		if err != nil {
			return err
		}
		if o.identityOrigin != nil || len(pair.Certificate) == 0 || pair.PrivateKey == nil {
			return errors.New("missing or conflicting TLS client identity")
		}
		if err := WithCertificate(pair)(o); err != nil {
			return err
		}
		o.identityOrigin = origin
		return nil
	}
}

func transportOrigin(endpoint string) (*url.URL, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Fragment != "" || u.RawQuery != "" || u.Opaque != "" || !sameACMEURLOrigin(u, u) || strings.HasSuffix(u.Host, ":") {
		return nil, errors.New("transport identity requires a trusted HTTPS service URL")
	}
	return u, nil
}

func (o *clientOptions) identityTransport(endpoint string, tr http.RoundTripper) (http.RoundTripper, error) {
	u, err := transportOrigin(endpoint)
	if err != nil || !sameACMEURLOrigin(u, o.identityOrigin) {
		return nil, errors.New("TLS client identity is not authorized for this endpoint")
	}
	t, ok := tr.(*http.Transport)
	if !ok || t.DialTLSContext != nil || t.DialTLS != nil || len(o.certificate.Certificate) == 0 || o.getClientCertificate != nil {
		return nil, errors.New("unsupported transport for TLS client identity")
	}
	// Never install a credential in a caller's shared connection pool.
	owned := t.Clone()
	if owned.TLSClientConfig == nil {
		owned.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	cfg := owned.TLSClientConfig
	if cfg.InsecureSkipVerify || cfg.GetClientCertificate != nil || len(cfg.Certificates) != 0 || (cfg.ServerName != "" && !strings.EqualFold(cfg.ServerName, u.Hostname())) {
		return nil, errors.New("TLS client identity requires a verified, unambiguous server and client")
	}
	cfg.Certificates = []tls.Certificate{o.certificate}
	cfg.ClientSessionCache = nil
	return &originTransport{Transport: owned, origin: o.identityOrigin}, nil
}

var errIdentityOrigin = errors.New("refusing to send TLS client identity outside the selected origin")

type originTransport struct {
	*http.Transport
	origin *url.URL
}

func (t *originTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil || req.URL.User != nil || !sameACMEURLOrigin(req.URL, t.origin) ||
		(req.Host != "" && !strings.EqualFold(req.Host, req.URL.Host)) {
		return nil, errIdentityOrigin
	}
	return t.Transport.RoundTrip(req)
}
