package ca

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
)

// get TLSConfig returns separate TLSConfigs for server and client with the
// same self-renewing certificate.
func (ca *CA) getTLSConfig(auth *authority.Authority) (*tls.Config, *tls.Config, error) {
	var serviceRoot *x509.Certificate
	if ca.config.AuthorityConfig != nil && (capability.IsComposite(ca.config.AuthorityConfig.X509Profile) || auth.RequiresSeparateServiceTLS()) {
		if ca.config.ServiceTLS == nil {
			return nil, nil, errors.New("separate service TLS identity is absent")
		}
		var err error
		serviceRoot, err = authority.LoadServiceTLSRoot(ca.config.ServiceTLS.Root)
		if err != nil {
			return nil, nil, err
		}
	}
	// Create initial TLS certificate
	tlsCrt, err := auth.GetTLSCertificate()
	if err != nil {
		return nil, nil, err
	}
	if serviceRoot != nil {
		if err := authority.VerifyServiceTLSIdentity(tlsCrt, serviceRoot, ca.config.DNSNames); err != nil {
			return nil, nil, err
		}
	}

	// Start tls renewer with the new certificate.
	// If a renewer was started, attempt to stop it before.
	if ca.renewer != nil {
		ca.renewer.Stop()
	}

	renew := RenewFunc(auth.GetTLSCertificate)
	if !ca.role.isMTC() {
		renew = ca.listenerSecurity.checkedRenewal(renew, ca.config.PQClientTLSProfile)
	}
	ca.renewer, err = NewTLSRenewer(tlsCrt, renew)
	if err != nil {
		return nil, nil, err
	}
	// A new signature cannot extend a certificate beyond its issuer.
	// Keep the validity checks used during listener transitions.
	ca.renewer.fixedExpiry = ca.config.MTC != nil && ca.config.MTC.ServiceTLSUntilIssuerExpiry
	if ca.opts.deferTLSRenewer {
		if err := ca.renewer.startPaused(); err != nil {
			return nil, nil, err
		}
	} else {
		ca.renewer.Run()
	}

	var serverTLSConfig *tls.Config
	if ca.config.TLS != nil {
		serverTLSConfig = ca.config.TLS.TLSConfig()
	} else {
		serverTLSConfig = &tls.Config{
			MinVersion: tls.VersionTLS12,
		}
	}

	// GetCertificate will only be called if the client supplies SNI
	// information or if tlsConfig.Certificates is empty.
	// When client requests are made using an IP address (as opposed to a domain
	// name) the server does not receive any SNI and may fallback to using the
	// first entry in the Certificates attribute; by setting the attribute to
	// empty we are implicitly forcing GetCertificate to be the only mechanism
	// by which the server can find it's own leaf Certificate.
	serverTLSConfig.Certificates = []tls.Certificate{}

	clientTLSConfig := serverTLSConfig.Clone()

	serverTLSConfig.GetCertificate = ca.renewer.GetCertificateForCA
	clientTLSConfig.GetClientCertificate = ca.renewer.GetClientCertificate
	if serviceRoot != nil && capability.IsComposite(ca.config.AuthorityConfig.X509Profile) {
		pool, err := x509.SystemCertPool()
		if err != nil {
			return nil, nil, err
		}
		pool.AddCert(serviceRoot)
		serverTLSConfig.ClientAuth = tls.NoClientCert
		serverTLSConfig.ClientCAs = nil
		clientTLSConfig.GetClientCertificate = nil
		clientTLSConfig.RootCAs = pool
		return serverTLSConfig, clientTLSConfig, nil
	}

	// initialize a certificate pool with root CA certificates to trust when doing mTLS.
	certPool := x509.NewCertPool()
	// initialize a certificate pool with root CA certificates to trust when connecting
	// to webhook servers
	rootCAsPool, err := x509.SystemCertPool()
	if err != nil {
		return nil, nil, err
	}
	for _, crt := range auth.GetRootCertificates() {
		certPool.AddCert(crt)
		rootCAsPool.AddCert(crt)
	}

	// adding the intermediate CA certificates to the pool will allow clients that
	// do mTLS but don't send an intermediate to successfully connect. The intermediates
	// added here are used when building a certificate chain.
	intermediates := tlsCrt.Certificate[1:]
	if serviceRoot != nil {
		rootCAsPool.AddCert(serviceRoot)
	}
	if serviceRoot != nil || ca.config.AuthorityConfig != nil && capability.IsSLH(ca.config.AuthorityConfig.X509Profile) {
		// A dedicated service identity is unrelated to the issuance hierarchy.
		intermediates = nil
		clientTLSConfig.GetClientCertificate = nil
	}
	for _, certBytes := range intermediates {
		cert, err := x509.ParseCertificate(certBytes)
		if err != nil {
			return nil, nil, err
		}
		certPool.AddCert(cert)
		rootCAsPool.AddCert(cert)
	}

	// Add support for mutual tls to renew certificates
	serverTLSConfig.ClientAuth = tls.VerifyClientCertIfGiven
	serverTLSConfig.ClientCAs = certPool

	clientTLSConfig.RootCAs = rootCAsPool

	return serverTLSConfig, clientTLSConfig, nil
}
