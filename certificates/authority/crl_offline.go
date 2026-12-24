// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

// RegenerateStoredCRL uses the normal CA signer initialization, including
// startup key matching, then stops before other services or timers start.
// The caller holds and owns the validated exclusive local database handle.
func RegenerateStoredCRL(cfg *config.Config, store *db.DB, prior *db.CertificateRevocationListInfo, pin string, password []byte) (err error) {
	invalid := errors.New("issuer, store or predecessor unavailable for local CRL generation")
	if cfg == nil || cfg.AuthorityConfig == nil || cfg.MTC != nil || cfg.SkipValidation || !cfg.CRL.IsEnabled() ||
		store == nil || store.SQLSchemaValidationOnly() || !store.CanCheckClientRevocation() ||
		prior == nil || prior.Number < 0 || prior.Number == math.MaxInt64 || len(pin) != 64 {
		return invalid
	}
	if opts := cfg.AuthorityConfig.Options; opts != nil && !opts.Is(apiv1.SoftCAS) {
		return invalid
	}
	bundle, err := pemutil.ReadCertificateBundle(cfg.IntermediateCert)
	if err != nil || len(bundle) == 0 || fmt.Sprintf("%x", sha256.Sum256(bundle[0].Raw)) != pin ||
		store.VerifyExistingIssuerRole(bundle[0], cfg.AuthorityConfig.RevocationOnlyIssuerSHA256 != "") != nil {
		return invalid
	}
	instance, err := New(cfg, WithQuietInit(), WithDatabase(store), WithPassword(password), func(a *Authority) error {
		a.offlineCRLIssuer = pin
		return nil
	})
	if err != nil {
		return invalid
	}
	defer func() { err = errors.Join(err, instance.compositeKMS.Close(), instance.keyManager.Close()) }()
	issuer := instance.GetIntermediateCertificate()
	now := time.Now()
	if issuer == nil || fmt.Sprintf("%x", sha256.Sum256(issuer.Raw)) != pin || now.Before(issuer.NotBefore) || !now.Before(issuer.NotAfter) {
		return invalid
	}
	point := cfg.CRL.IDPurl
	if point == "" {
		point = cfg.Audience("/1.0/crl")[0]
	}
	// A previous publication can be expired. Authenticate at its own signed
	// issue instant, and refuse a future, inconsistent or lost predecessor.
	parsed, err := x509.ParseRevocationList(prior.DER)
	if err != nil || parsed.ThisUpdate.After(now) {
		return invalid
	}
	meta, err := composite.VerifyIssuerCRL(issuer.Raw, prior.DER, point, parsed.ThisUpdate)
	if err != nil || !meta.Number.IsInt64() || meta.Number.Int64() != prior.Number ||
		!meta.NextUpdate.Equal(prior.ExpiresAt.Truncate(time.Second)) || store.CheckPublishedRevocations(meta.RevokedCertificateEntries) != nil {
		return invalid
	}
	if cfg.CRL.CacheDuration == nil || cfg.CRL.CacheDuration.Duration <= 0 {
		cfg.CRL.CacheDuration = config.DefaultCRLCacheDuration
	}
	if err := instance.GenerateCertificateRevocationList(); err != nil {
		return errors.New("local CRL generation failed, check publication before retry")
	}
	return nil
}
