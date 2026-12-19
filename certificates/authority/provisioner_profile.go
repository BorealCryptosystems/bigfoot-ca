package authority

import (
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
)

// validateIssuanceProvisionerProfile admits the ACME path only when the
// authorized provisioner is the instance currently configured on this CA.
func (a *Authority) validateIssuanceProvisionerProfile(profile string, prov provisioner.Interface) error {
	if capability.IsSLH(profile) {
		switch selected := prov.(type) {
		case *provisioner.JWK:
			if selected != nil {
				return nil
			}
		case *provisioner.X5C:
			if selected != nil {
				return nil
			}
		case *provisioner.ACME:
			if selected != nil && a.provisioners != nil {
				configured, err := a.LoadProvisionerByID(selected.GetID())
				if err == nil && configured == prov {
					return nil
				}
			}
		}
		return &capability.Error{
			Code:   capability.NotIntegratedCode,
			Reason: "SLH X.509 issuance is not integrated for this provisioner",
		}
	}
	if capability.IsComposite(profile) {
		switch p := prov.(type) {
		case *provisioner.JWK:
			if p != nil {
				return nil
			}
		case *provisioner.ACME:
			if p != nil && a.provisioners != nil {
				configured, err := a.LoadProvisionerByID(p.GetID())
				if err == nil && configured == prov {
					return nil
				}
			}
		}
		return &capability.Error{
			Code:   capability.NotIntegratedCode,
			Reason: "composite X.509 issuance is not integrated for this provisioner",
		}
	}
	if !capability.IsMLDSA(profile) {
		return nil
	}
	switch p := prov.(type) {
	case *provisioner.JWK:
		if p != nil {
			return nil
		}
	case *provisioner.ACME:
		if p != nil && a.provisioners != nil {
			configured, err := a.LoadProvisionerByID(p.GetID())
			if err == nil && configured == prov {
				return nil
			}
		}
	}
	return unsupportedMLDSAProvisioner()
}

// validateRenewalProvisionerProfile limits ML-DSA lifecycle operations to the
// concrete JWK provisioner. ACME renewals use a new authorized order.
func validateRenewalProvisionerProfile(profile string, prov provisioner.Interface) error {
	if capability.IsSLH(profile) {
		switch selected := prov.(type) {
		case *provisioner.JWK:
			if selected != nil {
				return nil
			}
		case *provisioner.X5C:
			if selected != nil {
				return nil
			}
		}
		return &capability.Error{
			Code:   capability.NotIntegratedCode,
			Reason: "SLH X.509 renewal is not integrated for this provisioner",
		}
	}
	if capability.IsComposite(profile) {
		if jwk, ok := prov.(*provisioner.JWK); ok && jwk != nil {
			return nil
		}
		return &capability.Error{
			Code:   capability.NotIntegratedCode,
			Reason: "composite X.509 renewal is not integrated for this provisioner",
		}
	}
	if !capability.IsMLDSA(profile) {
		return nil
	}
	if jwk, ok := prov.(*provisioner.JWK); ok && jwk != nil {
		return nil
	}
	return unsupportedMLDSAProvisioner()
}

func unsupportedMLDSAProvisioner() error {
	return &capability.Error{
		Code:   capability.NotIntegratedCode,
		Reason: "ML-DSA X.509 issuance is not integrated for this provisioner",
	}
}
