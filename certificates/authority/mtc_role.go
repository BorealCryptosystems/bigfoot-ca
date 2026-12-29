// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"errors"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
)

// validateMTCRole checks the embedded Authority boundary before initialization
// can open a store, load an administrator or start the classical CRL writer.
func (a *Authority) validateMTCRole() error {
	if !a.mtcRole {
		return nil
	}
	if a.config == nil || a.config.AuthorityConfig == nil {
		return errors.New("MTC role requires authority configuration")
	}
	if a.issuerRuntime != nil || a.config.HasIssuerPlan() {
		return errors.New("MTC and X.509 authority roles are mutually exclusive")
	}
	configured := a.config.AuthorityConfig
	if configured.EnableAdmin || len(configured.Admins) != 0 ||
		a.adminDB != nil || a.linkedCAToken != "" ||
		strings.EqualFold(configured.DeploymentType, "linked") ||
		strings.EqualFold(configured.DeploymentType, "hosted") {
		return errors.New("MTC role requires static administration")
	}
	if a.config.SSH != nil || a.config.ACMEPoP != nil {
		return errors.New("MTC role cannot enable SSH or ACME PoP")
	}
	if len(configured.Provisioners) != 1 {
		return errors.New("MTC role requires exactly one ACME provisioner")
	}
	selected, ok := configured.Provisioners[0].(*provisioner.ACME)
	if !ok || selected == nil || selected.GetID() == "" {
		return errors.New("MTC role requires a static ACME provisioner")
	}
	if a.config.MTC != nil && selected.GetID() != a.config.MTC.ProvisionerID {
		return errors.New("MTC role provisioner does not match configuration")
	}
	return nil
}
