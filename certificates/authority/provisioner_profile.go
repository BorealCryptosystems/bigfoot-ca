package authority

import (
	"crypto/x509"
	"reflect"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
)

func (a *Authority) activeX509Provisioner(p provisioner.Interface) bool {
	p = provisioner.AuthenticatedProvisioner(p)
	if a == nil || p == nil || reflect.ValueOf(p).Kind() != reflect.Pointer || reflect.ValueOf(p).IsNil() {
		return false
	}
	switch v := p.(type) {
	case *provisioner.JWK:
		if v == nil || v.Key == nil {
			return false
		}
	case *provisioner.ACME:
		if v == nil {
			return false
		}
	}
	a.adminMutex.RLock()
	defer a.adminMutex.RUnlock()
	if a.provisioners == nil {
		return false
	}
	current, ok := a.provisioners.Load(p.GetID())
	return ok && current == p
}

// Called before rendering. A second check using the verified subject and
// the rendered usages immediately precedes the reservation or signature.
func (a *Authority) validateIssuanceProvisionerProfile(issuer string, p provisioner.Interface) error {
	if reason := provisioner.AdapterRestriction(p, issuer, provisioner.IssueX509); reason != "" {
		return &capability.Error{Code: capability.NotIntegratedCode, Reason: reason}
	}
	if !provisioner.SubjectPolicy(p).AllowsOperation(provisioner.IssueX509) {
		return &capability.Error{Code: capability.InvalidProfileCode, Reason: "operation_denied"}
	}
	if issuer != "" && issuer != "classic" && !a.activeX509Provisioner(p) {
		return &capability.Error{Code: capability.NotIntegratedCode, Reason: "inactive_provisioner"}
	}
	return nil
}

func validateRenewalProvisionerProfile(issuer string, p provisioner.Interface) error {
	if reason := provisioner.AdapterRestriction(p, issuer, provisioner.RenewX509); reason != "" {
		return &capability.Error{Code: capability.NotIntegratedCode, Reason: reason}
	}
	return nil
}

func renewalOperation(rekey bool) provisioner.X509Operation {
	if rekey {
		return provisioner.RekeyX509
	}
	return provisioner.RenewX509
}

// checkRenderedPolicy is called after the credential, CSR or holder proof,
// issuer and provider have been checked by their respective owners. A
// provisioner replacement while a webhook was pending invalidates the grant.
func (a *Authority) checkRenderedPolicy(p provisioner.Interface, op provisioner.X509Operation, leaf *x509.Certificate) error {
	return a.checkRenderedIssuance(p, op, leaf, false)
}

func (a *Authority) checkRenderedIssuance(p provisioner.Interface, op provisioner.X509Operation, leaf *x509.Certificate, preauthorized bool) error {
	if a == nil || a.config == nil || a.config.AuthorityConfig == nil || leaf == nil {
		return errs.Forbidden("missing X.509 context")
	}
	return a.checkRenderedProfile(a.config.AuthorityConfig.X509Profile, p, op, leaf, preauthorized)
}

func (a *Authority) checkRenderedProfile(issuer string, p provisioner.Interface, op provisioner.X509Operation, leaf *x509.Certificate, preauthorized bool) error {
	if a == nil || a.config == nil || a.config.AuthorityConfig == nil || leaf == nil {
		return errs.Forbidden("missing X.509 context")
	}
	p = provisioner.AuthenticatedProvisioner(p)
	_, acme := p.(*provisioner.ACME)
	_, jwk := p.(*provisioner.JWK)
	// Only the MTC submission helpers can supply an issuer callback in
	// this role. Their engine checks precede this shared rendering step.
	mtc := a.mtcRole && preauthorized && op == provisioner.IssueX509 && (acme || jwk)
	if a.mtcRole && !mtc {
		return errs.Forbidden("MTC issuance requires an authorized submission")
	}
	// Internal classic issuance (including the listener certificate) may
	// have no provisioner. Non-X.509 adapters retain their own authorizers.
	if (issuer == "" || issuer == "classic") && !acme && !jwk {
		if _, _, native := provisioner.SignedSubjectSettings(p); !native {
			return nil
		}
	}
	proof := provisioner.HeldCertificate
	if op == provisioner.IssueX509 {
		proof = provisioner.SignedRequest
		if acme {
			proof = provisioner.AuthorizedOrder
		}
	}
	var subject string
	storage := a.db != nil
	if key, ok := leaf.PublicKey.(*mlkem.PublicKey); ok && key != nil {
		proof = provisioner.KEMPossession
		subject = string(key.Profile())
		storage = a.KEMPoPRecoveryAvailable()
	} else {
		var err error
		subject, err = provisioner.SignatureSubjectName(leaf.PublicKey)
		if err != nil {
			return errs.Forbidden("invalid rendered subject")
		}
	}
	providerReady := a.x509CAService != nil
	if a.UsesIssuerRuntime() {
		// Managed issuance must come through a revision-bound route. The
		// catalog validates the selected signer again immediately before use.
		providerReady = preauthorized && a.issuerRuntime.snapshot() != nil
	}
	reason := provisioner.ResolveX509WithClaims(provisioner.X509RequestDecision{
		Provisioner: p, Operation: op, Proof: proof, Issuer: issuer, Subject: subject,
		RevocationOnly: a.retiredIssuer != nil, Active: a.activeX509Provisioner(p) || a.activeRAIssuance(p, preauthorized, op),
		ProviderReady: providerReady, EngineReady: !a.mtcRole || mtc, StorageReady: storage,
	}, a.config.AuthorityConfig.RenewalClaims())
	if reason != "" {
		return errs.Forbidden("X.509 request denied: %s", reason)
	}
	if err := provisioner.SubjectPolicy(p).CheckTemplate(leaf); err != nil {
		return errs.ForbiddenErr(err, "X.509 template denied by provisioner")
	}
	return nil
}

// checkSignedUsages validates the actual DER before storing or returning a
// certificate. A CAS may encode different extensions than the input template.
func checkSignedUsages(p provisioner.Interface, der []byte) error {
	policy := provisioner.SubjectPolicy(p)
	if policy == nil {
		return nil
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil || policy.CheckTemplate(cert) != nil {
		return errs.InternalServer("signed certificate violates provisioner policy")
	}
	return nil
}
