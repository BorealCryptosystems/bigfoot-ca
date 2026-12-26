package authority

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"time"

	"github.com/pkg/errors"
	"github.com/smallstep/nosql/database"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

// CertificateRevocationListInfo contains a CRL in DER format and associated metadata.
type CertificateRevocationListInfo struct {
	Number    int64
	ExpiresAt time.Time
	Duration  time.Duration
	Data      []byte
}

// GetCertificateRevocationList will return the currently generated CRL from the DB, or a not implemented
// error if the underlying AuthDB does not support CRLs
func (a *Authority) GetCertificateRevocationList() (*CertificateRevocationListInfo, error) {
	if a.hasScopedLists() {
		return nil, errs.BadRequest("an exact CRL location is required")
	}
	if !a.config.CRL.IsEnabled() {
		return nil, errs.Wrap(http.StatusNotFound, errors.Errorf("Certificate Revocation Lists are not enabled"), "authority.GetCertificateRevocationList")
	}

	crlDB, ok := a.db.(db.CertificateRevocationListDB)
	if !ok {
		return nil, errs.Wrap(http.StatusNotImplemented, errors.Errorf("Database does not support Certificate Revocation Lists"), "authority.GetCertificateRevocationList")
	}

	crlInfo, err := crlDB.GetCRL()
	if err != nil {
		if a.mtcRole {
			return nil, errs.Errorf(http.StatusServiceUnavailable,
				"MTC CRL is unavailable")
		}
		return nil, errs.Wrap(http.StatusInternalServerError, err, "authority.GetCertificateRevocationList")
	}
	sqlMTC := false
	if store, ok := crlDB.(*db.DB); ok {
		sqlMTC = a.mtcRole && store.SQLSchemaValidationOnly()
	}
	if a.mtcRole && (crlInfo == nil || crlInfo.ExpiresAt.IsZero() ||
		!sqlMTC && !time.Now().Before(crlInfo.ExpiresAt)) {
		return nil, errs.Errorf(http.StatusServiceUnavailable,
			"MTC CRL is unavailable or expired")
	}

	return &CertificateRevocationListInfo{
		Number:    crlInfo.Number,
		ExpiresAt: crlInfo.ExpiresAt,
		Duration:  crlInfo.Duration,
		Data:      crlInfo.DER,
	}, nil
}

// GenerateCertificateRevocationList generates a DER representation of a signed CRL and stores it in the
// database. Returns nil if CRL generation has been disabled in the config
func (a *Authority) GenerateCertificateRevocationList() error {
	if a.hasScopedLists() && !a.mtcRole {
		return a.refreshScoped(context.Background(), true)
	}
	if a.mtcRole {
		return errs.Forbidden("classical CRL generation is unavailable in an MTC authority")
	}
	if !a.config.CRL.IsEnabled() {
		return nil
	}

	crlDB, ok := a.db.(db.CertificateRevocationListDB)
	if !ok {
		return errors.Errorf("Database does not support CRL generation")
	}

	// The selected issuer determines which optional CRL generator is required.
	// The classical path keeps the existing CAS interface.
	profile := ""
	if a.config.AuthorityConfig != nil {
		profile = a.config.AuthorityConfig.X509Profile
	}
	var createCRL func(*casapi.CreateCRLRequest) (*casapi.CreateCRLResponse, error)
	if capability.IsComposite(profile) {
		generator, ok := a.x509CAService.(casapi.CompositeCertificateAuthorityCRLGenerator)
		if !ok {
			return errors.New("CA does not support composite CRL generation")
		}
		createCRL = generator.CreateCompositeCRL
	} else if capability.IsSLH(profile) {
		generator, ok := a.x509CAService.(casapi.SLHCertificateAuthorityCRLGenerator)
		if !ok {
			return errors.New("CA does not support SLH CRL generation")
		}
		createCRL = generator.CreateSLHCRL
	} else {
		generator, ok := a.x509CAService.(casapi.CertificateAuthorityCRLGenerator)
		if !ok {
			return errors.New("CA does not support CRL generation")
		}
		createCRL = generator.CreateCRL
	}

	// use a mutex to ensure only one CRL is generated at a time to avoid
	// concurrency issues
	a.crlMutex.Lock()
	defer a.crlMutex.Unlock()

	crlInfo, err := crlDB.GetCRL()
	if err != nil && !database.IsErrNotFound(err) {
		return errors.Wrap(err, "could not retrieve CRL from database")
	}

	now := time.Now().Truncate(time.Second).UTC()
	revokedList, err := crlDB.GetRevokedCertificates()
	if err != nil {
		return errors.Wrap(err, "could not retrieve revoked certificates list from database")
	}

	// Number is a monotonically increasing integer (essentially the CRL version
	// number) that we need to keep track of and increase every time we generate
	// a new CRL
	var bn big.Int
	if crlInfo != nil {
		bn.SetInt64(crlInfo.Number + 1)
	}

	// Convert our database db.RevokedCertificateInfo types into the x509
	// representation ready for the CAS to sign it
	var revokedCertificateEntries []x509.RevocationListEntry
	skipExpiredTime := now.Add(-config.DefaultCRLExpiredDuration)
	for _, revokedCert := range *revokedList {
		// skip expired certificates
		if !revokedCert.ExpiresAt.IsZero() && revokedCert.ExpiresAt.Before(skipExpiredTime) {
			continue
		}

		var sn big.Int
		sn.SetString(revokedCert.Serial, 10)
		revokedCertificateEntries = append(revokedCertificateEntries, x509.RevocationListEntry{
			SerialNumber:   &sn,
			RevocationTime: revokedCert.RevokedAt,
			ReasonCode:     revokedCert.ReasonCode,
		})
	}

	var updateDuration time.Duration
	if a.config.CRL.CacheDuration != nil {
		updateDuration = a.config.CRL.CacheDuration.Duration
	} else if crlInfo != nil {
		updateDuration = crlInfo.Duration
	}

	// Create a RevocationList representation ready for the CAS to sign
	// TODO: allow SignatureAlgorithm to be specified?
	revocationList := x509.RevocationList{
		SignatureAlgorithm:        0,
		RevokedCertificateEntries: revokedCertificateEntries,
		Number:                    &bn,
		ThisUpdate:                now,
		NextUpdate:                now.Add(updateDuration),
	}

	// Set CRL IDP to config item, otherwise, leave as default
	var fullName string
	if a.config.CRL.IDPurl != "" {
		fullName = a.config.CRL.IDPurl
	} else {
		fullName = a.config.Audience("/1.0/crl")[0]
	}

	// Add distribution point.
	//
	// Note that this is currently using the port 443 by default.
	if b, err := marshalDistributionPoint(fullName); err == nil {
		revocationList.ExtraExtensions = []pkix.Extension{
			{Id: oidExtensionIssuingDistributionPoint, Critical: true, Value: b},
		}
	}

	certificateRevocationList, err := createCRL(&casapi.CreateCRLRequest{RevocationList: &revocationList})
	if err != nil {
		return errors.Wrap(err, "could not create CRL")
	}

	if a.offlineCRLIssuer != "" {
		issuer := a.GetIntermediateCertificate()
		if certificateRevocationList == nil || issuer == nil {
			return errors.New("missing local signed CRL")
		}
		signed, verificationErr := composite.VerifyIssuerCRL(issuer.Raw, certificateRevocationList.CRL, fullName, now)
		if verificationErr != nil || signed.Number.Cmp(&bn) != 0 || len(signed.RevokedCertificateEntries) != len(revokedCertificateEntries) {
			return errors.New("local CRL does not match its scope or number")
		}
		store, ok := a.db.(*db.DB)
		if !ok || store.CheckPublishedRevocations(signed.RevokedCertificateEntries) != nil {
			return errors.New("local CRL does not match the durable revocations")
		}
	}
	if a.retiredIssuer != nil {
		if certificateRevocationList == nil || !retiredCRLMatches(
			certificateRevocationList.CRL, a.retiredIssuer, &revocationList) {
			return errors.New("retired issuer CRL does not match the durable revocations")
		}
	}

	// Create a new db.CertificateRevocationListInfo, which stores the new Number we just generated, the
	// expiry time, duration, and the DER-encoded CRL
	newCRLInfo := db.CertificateRevocationListInfo{
		Number:    bn.Int64(),
		ExpiresAt: revocationList.NextUpdate,
		DER:       certificateRevocationList.CRL,
		Duration:  updateDuration,
	}

	// Store the CRL in the database ready for retrieval by api endpoints
	err = crlDB.StoreCRL(&newCRLInfo)
	if err != nil {
		return errors.Wrap(err, "could not store CRL in database")
	}

	return nil
}
