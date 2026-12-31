// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/tls"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/smallstep/nosql"
)

// CheckServiceConfiguration checks the same static service boundaries as
// startup with no injected providers. It opens no store, listener or key.
func CheckServiceConfiguration(cfg *config.Config) error {
	o := &options{}
	role, err := selectAuthorityRole(cfg, o)
	if err != nil {
		return err
	}
	policy, err := cfg.ResolveListenerTLS()
	if err != nil {
		return err
	}
	return validateServiceRequirements(cfg, role, policy, o)
}

func validateServiceRequirements(cfg *config.Config, role authorityRole, policy config.ListenerTLS, o *options) error {
	if cfg.RAOperations != nil && (role.isMTC() || o.tlsConfig != nil || o.x509CAService != nil || o.linkedCAToken != "" || o.database != nil ||
		(policy.ClientAuth != tls.VerifyClientCertIfGiven && policy.ClientAuth != tls.RequireAndVerifyClientCert)) {
		return errors.New("RA requires local persistent authority and CA-managed client verification")
	}
	if policy.Explicit && role.isMTC() {
		return errors.New("listener TLS policy requires CA-managed HTTPS")
	}
	if policy.ClientAuth == tls.RequireAndVerifyClientCert {
		if role.isMTC() {
			return errors.New("strict HTTPS client authentication is unavailable for an MTC authority")
		}
		if o.tlsConfig != nil {
			return errors.New("strict HTTPS client authentication cannot use an injected TLS configuration")
		}
		if cfg.DB == nil && o.database == nil {
			return errors.New("strict HTTPS client authentication requires a revocation database")
		}
		if cfg.InsecureAddress != "" && cfg.AuthorityConfig != nil {
			for _, p := range cfg.AuthorityConfig.Provisioners {
				if p != nil && p.GetType() == provisioner.TypeSCEP {
					return errors.New("strict HTTPS client authentication cannot serve SCEP over HTTP")
				}
			}
		}
	}
	if role.isMTC() {
		if cfg.DB == nil {
			return errors.New("MTC authority requires persistent database configuration")
		}
	}
	if err := cfg.ValidateSLHProofIdentity(); err != nil {
		return err
	}
	if cfg.ACMEPoP == nil && cfg.AuthorityConfig != nil {
		for _, item := range cfg.AuthorityConfig.Provisioners {
			if p, ok := item.(*provisioner.ACME); ok && p != nil &&
				(p.KEMEnrollment != nil || p.KEMPolicy != nil) {
				return errors.New("KEM enrollment requires a configured acmePoP service")
			}
		}
	}
	if err := validateLocalBootstrap(cfg, o); err != nil {
		return err
	}
	if cfg.DB == nil && cfg.ACMEOrderLimits != nil {
		return errors.New("ACME order limits require a configured database")
	}

	if cfg.DB != nil && o.database == nil {
		if _, err := nosql.DriverScope(cfg.DB.Type); err != nil {
			return errors.New("authority database driver unavailable")
		}
		if !role.isMTC() {
			if isSQLAuthorityStore(cfg.DB) || cfg.ACMEPoP != nil {
				if _, err := canonicalAuthorityID(cfg); err != nil {
					return err
				}
			} else if cfg.AuthorityConfig != nil && cfg.AuthorityConfig.AuthorityID != "" {
				if err := validateLocalID(cfg.AuthorityConfig.AuthorityID); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
