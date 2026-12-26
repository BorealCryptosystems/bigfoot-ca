package authority

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"net/http"
	"time"

	"github.com/pkg/errors"
	"golang.org/x/crypto/ssh"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/sshpop"
)

// RevokeOptions are the options for the Revoke API.
type RevokeOptions struct {
	Serial      string
	Reason      string
	ReasonCode  int
	PassiveOnly bool
	MTLS        bool
	ACME        bool
	Crt         *x509.Certificate
	// VerifiedChains is the TLS peer chain accepted by the server when MTLS is set.
	VerifiedChains                [][]*x509.Certificate
	OTT                           string
	verifiedSLHProofProvisionerID string
	verifiedSLHProofTokenID       string
}

// Revoke revokes a certificate.
//
// NOTE: Only supports passive revocation - prevent existing certificates from
// being renewed.
//
// TODO: Add OCSP and CRL support.
func (a *Authority) Revoke(ctx context.Context, revokeOpts *RevokeOptions) error {
	if a.mtcRole {
		return errs.Forbidden("classical revocation is unavailable in an MTC authority")
	}
	if a.hasScopedLists() && provisioner.MethodFromContext(ctx) != provisioner.SSHRevokeMethod {
		_, err := a.RevokeScoped(ctx, [16]byte{}, revokeOpts)
		return err
	}
	return a.revokeWithCRL(ctx, revokeOpts, a.GenerateCertificateRevocationList)
}

func (a *Authority) revokeWithCRL(ctx context.Context, revokeOpts *RevokeOptions,
	generateCRL func() error,
) error {
	if a.retiredIssuer != nil && a.checkRetiredTarget(revokeOpts) != nil {
		return errs.Forbidden("revocation target is outside the retired issuer scope")
	}
	if revokeOpts != nil && revokeOpts.MTLS {
		if revokeOpts.Crt == nil || revokeOpts.Crt.SerialNumber == nil ||
			revokeOpts.Serial != revokeOpts.Crt.SerialNumber.String() ||
			len(revokeOpts.VerifiedChains) == 0 ||
			len(revokeOpts.VerifiedChains[0]) == 0 ||
			revokeOpts.VerifiedChains[0][0] == nil ||
			!bytes.Equal(revokeOpts.VerifiedChains[0][0].Raw,
				revokeOpts.Crt.Raw) {
			return errs.Forbidden("client certificate was not verified for self-revocation")
		}
		store, ok := a.db.(*db.DB)
		if !ok {
			return errs.Forbidden("local certificate issuance register is unavailable")
		}
		matched, err := store.HasExactIssuedClientCertificate(revokeOpts.Crt)
		if err != nil || !matched {
			return errs.Forbidden("client certificate is not recorded by this authority")
		}
	}
	if a.config != nil && a.config.AuthorityConfig != nil &&
		capability.IsMLDSA(a.config.AuthorityConfig.X509Profile) &&
		revokeOpts != nil && revokeOpts.MTLS {
		if err := a.validateMLDSARegisteredCertificate(
			a.config.AuthorityConfig.X509Profile, revokeOpts.Crt); err != nil {
			return err
		}
	}
	opts := []any{
		errs.WithKeyVal("serialNumber", revokeOpts.Serial),
		errs.WithKeyVal("reasonCode", revokeOpts.ReasonCode),
		errs.WithKeyVal("reason", revokeOpts.Reason),
		errs.WithKeyVal("passiveOnly", revokeOpts.PassiveOnly),
		errs.WithKeyVal("MTLS", revokeOpts.MTLS),
		errs.WithKeyVal("ACME", revokeOpts.ACME),
		errs.WithKeyVal("context", provisioner.MethodFromContext(ctx).String()),
	}
	if revokeOpts.MTLS || revokeOpts.ACME {
		opts = append(opts, errs.WithKeyVal("certificate", base64.StdEncoding.EncodeToString(revokeOpts.Crt.Raw)))
	} else {
		opts = append(opts, errs.WithKeyVal("token", revokeOpts.OTT))
	}

	rci := &db.RevokedCertificateInfo{
		Serial:     revokeOpts.Serial,
		ReasonCode: revokeOpts.ReasonCode,
		Reason:     revokeOpts.Reason,
		MTLS:       revokeOpts.MTLS,
		ACME:       revokeOpts.ACME,
		RevokedAt:  time.Now().UTC(),
	}

	// For X509 CRLs attempt to get the expiration date of the certificate.
	if provisioner.MethodFromContext(ctx) == provisioner.RevokeMethod {
		if revokeOpts.Crt == nil {
			cert, err := a.db.GetCertificate(revokeOpts.Serial)
			if err == nil {
				rci.ExpiresAt = cert.NotAfter
			}
		} else {
			rci.ExpiresAt = revokeOpts.Crt.NotAfter
		}
	}

	// If not mTLS nor ACME, then get the TokenID of the token.
	if revokeOpts.verifiedSLHProofProvisionerID != "" {
		rci.ProvisionerID = revokeOpts.verifiedSLHProofProvisionerID
		rci.TokenID = revokeOpts.verifiedSLHProofTokenID
	} else if !revokeOpts.MTLS && !revokeOpts.ACME {
		var claims Claims
		var p provisioner.Interface
		var token *jose.JSONWebToken
		var err error
		compositeSSHRevoke := a.config != nil &&
			provisioner.MethodFromContext(ctx) == provisioner.SSHRevokeMethod &&
			sshpop.IsComposite(revokeOpts.OTT, a.config.MaxSSHCompositeCertificateBytes())
		if compositeSSHRevoke {
			// The SSH route has already verified this proof.
			var parsed *Claims
			p, parsed, err = a.getProvisionerFromToken(revokeOpts.OTT)
			if err != nil {
				return errs.Wrap(http.StatusUnauthorized, err, "authority.Revoke; error parsing SSHPOP token", opts...)
			}
			claims = *parsed
		} else {
			if jose.SelectSLHX5cToken(revokeOpts.OTT, a.MaxCompositeLifecycleBytes()) {
				return errs.Unauthorized("SLH X5C routes require proof v1")
			}
			token, err = jose.ParseSigned(revokeOpts.OTT)
			if err != nil {
				return errs.Wrap(http.StatusUnauthorized, err, "authority.Revoke; error parsing token", opts...)
			}
			if err = token.UnsafeClaimsWithoutVerification(&claims); err != nil {
				return errs.Wrap(http.StatusUnauthorized, err, "authority.Revoke", opts...)
			}
		}

		// Verify that the serial in the token matches the serial from the request.
		if revokeOpts.Serial != claims.Subject {
			return errs.ApplyOptions(
				errs.Forbidden(
					"request serial number %q and token subject %q do not match",
					revokeOpts.Serial, claims.Subject,
				), opts...,
			)
		}

		// This method will also validate the audiences for JWK provisioners.
		if !compositeSSHRevoke {
			p, err = a.LoadProvisionerByToken(token, &claims.Claims)
			if err != nil {
				return err
			}
		}
		rci.ProvisionerID = p.GetID()
		rci.TokenID, err = p.GetTokenID(revokeOpts.OTT)
		if err != nil && !errors.Is(err, provisioner.ErrAllowTokenReuse) {
			return errs.Wrap(http.StatusInternalServerError, err, "authority.Revoke; could not get ID for token")
		}
		opts = append(opts,
			errs.WithKeyVal("provisionerID", rci.ProvisionerID),
			errs.WithKeyVal("tokenID", rci.TokenID),
		)
	} else if p, err := a.LoadProvisionerByCertificate(revokeOpts.Crt); err == nil {
		// Load the Certificate provisioner if one exists.
		rci.ProvisionerID = p.GetID()
		opts = append(opts, errs.WithKeyVal("provisionerID", rci.ProvisionerID))
	}

	failRevoke := func(err error) error {
		switch {
		case errors.Is(err, db.ErrNotImplemented):
			return errs.NotImplemented("authority.Revoke; no persistence layer configured", opts...)
		case errors.Is(err, db.ErrAlreadyExists):
			return errs.ApplyOptions(
				errs.BadRequest("certificate with serial number '%s' is already revoked", rci.Serial),
				opts...,
			)
		default:
			return errs.Wrap(http.StatusInternalServerError, err, "authority.Revoke", opts...)
		}
	}

	if provisioner.MethodFromContext(ctx) == provisioner.SSHRevokeMethod {
		if err := a.revokeSSH(nil, rci); err != nil {
			return failRevoke(err)
		}
	} else {
		if rci.ProvisionerID != "" && a.provisioners != nil {
			active, err := a.LoadProvisionerByID(rci.ProvisionerID)
			if err != nil || provisioner.ResolveX509(provisioner.X509RequestDecision{
				Provisioner: active, Operation: provisioner.RevokeX509, Proof: provisioner.AuthorizedRevocation,
				Active: active != nil, StorageReady: a.db != nil,
			}) != "" {
				return errs.Forbidden("revocation denied by current provisioner")
			}
		}
		// Revoke an X.509 certificate using CAS. If the certificate is not
		// provided we will try to read it from the db. If the read fails we
		// won't throw an error as it will be responsibility of the CAS
		// implementation to require a certificate.
		var revokedCert *x509.Certificate
		if revokeOpts.Crt != nil {
			revokedCert = revokeOpts.Crt
		} else if rci.Serial != "" {
			revokedCert, _ = a.db.GetCertificate(rci.Serial)
		}

		// CAS operation, note that SoftCAS (default) is a noop.
		// The revoke happens when this is stored in the db.
		if !a.mtcRole {
			_, err := a.x509CAService.RevokeCertificate(&casapi.RevokeCertificateRequest{
				Certificate:  revokedCert,
				SerialNumber: rci.Serial,
				Reason:       rci.Reason,
				ReasonCode:   rci.ReasonCode,
				PassiveOnly:  revokeOpts.PassiveOnly,
			})
			if err != nil {
				return errs.Wrap(http.StatusInternalServerError, err, "authority.Revoke", opts...)
			}
		}

		if a.mtcRole {
			if store, ok := a.db.(*db.DB); ok && store.SQLSchemaValidationOnly() {
				serverNow, err := store.ServerNow(ctx)
				if err != nil || serverNow.IsZero() {
					return failRevoke(errors.New("MTC SQL revocation clock is unavailable"))
				}
				rci.RevokedAt = serverNow.UTC()
			}
		}

		// Save as revoked in the Db.
		if err := a.revoke(revokedCert, rci); err != nil {
			return failRevoke(err)
		}

		// Generate a new CRL so CRL requesters will always get an up-to-date
		// CRL whenever they request it.
		if a.config.CRL.IsEnabled() && a.config.CRL.GenerateOnRevoke {
			if err := generateCRL(); err != nil {
				return errs.Wrap(http.StatusInternalServerError, err, "authority.Revoke", opts...)
			}
		}
	}

	return nil
}

func (a *Authority) revoke(crt *x509.Certificate, rci *db.RevokedCertificateInfo) error {
	if a.mtcRole {
		return a.db.Revoke(rci)
	}
	if lca, ok := a.adminDB.(interface {
		Revoke(*x509.Certificate, *db.RevokedCertificateInfo) error
	}); ok {
		return lca.Revoke(crt, rci)
	}
	return a.db.Revoke(rci)
}

func (a *Authority) revokeSSH(crt *ssh.Certificate, rci *db.RevokedCertificateInfo) error {
	if lca, ok := a.adminDB.(interface {
		RevokeSSH(*ssh.Certificate, *db.RevokedCertificateInfo) error
	}); ok {
		return lca.RevokeSSH(crt, rci)
	}
	return a.db.RevokeSSH(rci)
}
