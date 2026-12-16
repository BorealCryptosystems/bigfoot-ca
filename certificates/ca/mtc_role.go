// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"fmt"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
)

// validateMTCRoleConfig checks the static boundaries before authority.New can
// initialize provisioners, an AdminDB, a key manager, or a CRL writer.
func validateMTCRoleConfig(cfg *config.Config, options *options) error {
	if cfg == nil || options == nil {
		return fmt.Errorf("%w: role requires a CA configuration", errMTCServices)
	}
	if cfg.MTC == nil && options.mtc == nil {
		return nil
	}
	if cfg.MTC != nil && options.mtc != nil {
		return fmt.Errorf("%w: role has two configurations", errMTCServices)
	}
	if cfg.AuthorityConfig == nil {
		return fmt.Errorf("%w: role requires authority configuration", errMTCServices)
	}
	if cfg.AuthorityConfig.EnableAdmin || options.linkedCAToken != "" ||
		len(cfg.AuthorityConfig.Admins) != 0 ||
		strings.EqualFold(cfg.AuthorityConfig.DeploymentType, "linked") ||
		strings.EqualFold(cfg.AuthorityConfig.DeploymentType, "hosted") {
		return fmt.Errorf("%w: role requires static administration", errMTCServices)
	}
	if cfg.ACMEPoP != nil {
		return fmt.Errorf("%w: role cannot enable ACME PoP", errMTCServices)
	}
	if cfg.SSH != nil {
		return fmt.Errorf("%w: role cannot enable SSH", errMTCServices)
	}
	provisionerID := ""
	if cfg.MTC != nil {
		provisionerID = cfg.MTC.ProvisionerID
	} else {
		provisionerID = options.mtc.ProvisionerID
	}
	if provisionerID == "" || len(cfg.AuthorityConfig.Provisioners) != 1 {
		return fmt.Errorf("%w: role requires exactly one static ACME provisioner", errMTCServices)
	}
	selected, ok := cfg.AuthorityConfig.Provisioners[0].(*provisioner.ACME)
	if !ok || selected == nil || selected.GetID() != provisionerID {
		return fmt.Errorf("%w: role requires ACME provisioner %q", errMTCServices, provisionerID)
	}
	return nil
}
