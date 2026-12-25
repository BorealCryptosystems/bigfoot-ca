// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"crypto/x509"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/mandate"
	"net/http"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api/render"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/cast"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
)

type slhProofV1SSHSignAuthority interface {
	GetConfig() *config.Config
	AuthorizeSSHSignWithSLHProofV1(context.Context,
		authority.SLHProofV1RenewRequest) (authority.SLHProofV1SSHSignDecision, error)
	SignSSH(context.Context, ssh.PublicKey, provisioner.SignSSHOptions,
		...provisioner.SignOption) (*ssh.Certificate, error)
	SignSSHAddUser(context.Context, ssh.PublicKey, *ssh.Certificate) (*ssh.Certificate, error)
	SignWithContext(context.Context, *x509.CertificateRequest,
		provisioner.SignOptions, ...provisioner.SignOption) ([]*x509.Certificate, error)
	SignSLHWithContext(context.Context, casapi.X509Request,
		provisioner.SignOptions, ...provisioner.SignOption) ([]casapi.X509Certificate, error)
}

func sshSignSLHProofV1IfSelected(w http.ResponseWriter, r *http.Request) bool {
	a := mustAuthority(r.Context())
	signer, ok := a.(slhProofV1SSHSignAuthority)
	if !ok || signer.GetConfig() == nil || !signer.GetConfig().SLHProofActive() {
		return false
	}
	policy := signer.GetConfig().EffectiveSLHProofPolicy()
	selected, err := selectSLHProofV1MediaType(r, policy.HeaderBytes)
	if err != nil {
		render.Error(w, r, errs.BadRequest("invalid SLH proof content type"))
		return true
	}
	if !selected {
		return false
	}
	if len(r.Header.Values("Authorization")) != 0 {
		render.Error(w, r, errs.BadRequest("SLH proof must be in the request body"))
		return true
	}
	envelope, err := readSLHProofV1Envelope(r, slhProofV1LimitsFromPolicy(policy))
	if err != nil {
		render.Error(w, r, errs.BadRequest("invalid SLH proof envelope"))
		return true
	}
	ctx := provisioner.NewContextWithMethod(r.Context(), provisioner.SSHSignMethod)
	decision, err := signer.AuthorizeSSHSignWithSLHProofV1(ctx,
		authority.SLHProofV1RenewRequest{
			Proof: envelope.proof, PresentedLeafDER: envelope.certificate,
			IntermediatesDER: envelope.intermediates, Request: envelope.request,
		})
	if err != nil {
		render.Error(w, r, err)
		return true
	}
	ctx = provisioner.NewContextWithCertType(ctx, decision.Options.CertType)
	certificate, err := signer.SignSSH(ctx, decision.PublicKey,
		decision.Options, decision.SignOptions...)
	if err != nil {
		render.Error(w, r, errs.ForbiddenErr(err, "error signing ssh certificate"))
		return true
	}
	var addUser *SSHCertificate
	if decision.AddUserPublicKey != nil && authority.IsValidForAddUser(certificate) == nil {
		issued, err := signer.SignSSHAddUser(ctx, decision.AddUserPublicKey, certificate)
		if err != nil {
			render.Error(w, r, errs.ForbiddenErr(err, "error signing ssh certificate"))
			return true
		}
		addUser = &SSHCertificate{issued}
	}
	var identity []Certificate
	if decision.IdentityCSR != nil {
		options := append([]provisioner.SignOption{}, decision.IdentityOptions...)
		options = append(options, &identityModifier{
			Identity:  getIdentityURI(decision.IdentityCSR),
			NotBefore: time.Unix(cast.Int64(certificate.ValidAfter), 0),
			NotAfter:  time.Unix(cast.Int64(certificate.ValidBefore), 0),
		})
		identityContext := provisioner.NewContextWithMethod(r.Context(), provisioner.SignIdentityMethod)
		var chain []*x509.Certificate
		identityContext = mandate.Bind(identityContext, mandate.SSHIdentity, decision.IdentityCSR.Raw, envelope.proof, options)
		managed, ok := authority.FromContext(identityContext)
		if capability.IsSLH(signer.GetConfig().AuthorityConfig.X509Profile) && !(ok && managed.UsesIssuerRuntime()) {
			request, parseErr := casapi.ParseClassicRequest(decision.IdentityCSR.Raw)
			if parseErr != nil {
				render.Error(w, r, errs.BadRequest("invalid identity CSR"))
				return true
			}
			var signed []casapi.X509Certificate
			signed, err = signer.SignSLHWithContext(identityContext,
				request, provisioner.SignOptions{}, options...)
			if err == nil {
				for _, item := range signed {
					var parsed *x509.Certificate
					parsed, err = x509.ParseCertificate(item.RawDER())
					if err != nil {
						break
					}
					chain = append(chain, parsed)
				}
			}
		} else {
			chain, err = signer.SignWithContext(identityContext,
				decision.IdentityCSR, provisioner.SignOptions{}, options...)
		}
		if err != nil {
			render.Error(w, r, errs.ForbiddenErr(err, "error signing identity certificate"))
			return true
		}
		if len(chain) == 0 {
			render.Error(w, r, errs.InternalServer("empty identity certificate chain"))
			return true
		}
		identity = certChainToPEM(chain)
	}
	LogSSHCertificate(w, certificate)
	render.JSONStatus(w, r, &SSHSignResponse{
		Certificate:        SSHCertificate{certificate},
		AddUserCertificate: addUser, IdentityCertificate: identity,
	}, http.StatusCreated)
	return true
}
