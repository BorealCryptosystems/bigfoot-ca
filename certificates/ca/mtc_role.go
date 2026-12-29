// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"fmt"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/go-chi/chi/v5"
)

type authorityRole string

const (
	classicAuthorityRole authorityRole = "classic"
	mtcAuthorityRole     authorityRole = "mtc"
)

func (role authorityRole) isMTC() bool {
	return role == mtcAuthorityRole
}

// routeAuthorityAPI derives the direct API surface from the selected role.
// ACME and the MTC distribution services are mounted separately.
func routeAuthorityAPI(r chi.Router, role authorityRole) error {
	var route func(api.Router)
	switch role {
	case classicAuthorityRole:
		route = api.Route
	case mtcAuthorityRole:
		route = api.RouteMTC
	default:
		return fmt.Errorf("unknown authority role %q", role)
	}
	route(r)
	r.Route("/1.0", func(versioned chi.Router) {
		route(versioned)
	})
	return nil
}

// selectAuthorityRole checks the static boundaries before authority.New can
// initialize provisioners, an AdminDB, a key manager, or a CRL writer.
func selectAuthorityRole(cfg *config.Config, options *options) (authorityRole, error) {
	if cfg == nil || options == nil {
		return "", fmt.Errorf("%w: role requires a CA configuration", errMTCServices)
	}
	if cfg.MTC == nil && options.mtc == nil {
		return classicAuthorityRole, nil
	}
	if cfg.MTC != nil && options.mtc != nil {
		return "", fmt.Errorf("%w: role has two configurations", errMTCServices)
	}
	if options.issuerService != nil || options.x509CAService != nil || cfg.HasIssuerPlan() {
		return "", fmt.Errorf("%w: MTC and X.509 authority roles are mutually exclusive", errMTCServices)
	}
	if cfg.DB != nil {
		if err := config.ValidateMTCDatabaseType(cfg.DB.Type); err != nil {
			return "", err
		}
	}
	if cfg.AuthorityConfig == nil {
		return "", fmt.Errorf("%w: role requires authority configuration", errMTCServices)
	}
	if cfg.AuthorityConfig.EnableAdmin || options.linkedCAToken != "" ||
		len(cfg.AuthorityConfig.Admins) != 0 ||
		strings.EqualFold(cfg.AuthorityConfig.DeploymentType, "linked") ||
		strings.EqualFold(cfg.AuthorityConfig.DeploymentType, "hosted") {
		return "", fmt.Errorf("%w: role requires static administration", errMTCServices)
	}
	if cfg.ACMEPoP != nil {
		return "", fmt.Errorf("%w: role cannot enable ACME PoP", errMTCServices)
	}
	if cfg.SSH != nil {
		return "", fmt.Errorf("%w: role cannot enable SSH", errMTCServices)
	}
	provisionerID := ""
	if cfg.MTC != nil {
		provisionerID = cfg.MTC.ProvisionerID
	} else {
		provisionerID = options.mtc.ProvisionerID
	}
	if provisionerID == "" || len(cfg.AuthorityConfig.Provisioners) != 1 {
		return "", fmt.Errorf("%w: role requires exactly one static ACME provisioner", errMTCServices)
	}
	selected, ok := cfg.AuthorityConfig.Provisioners[0].(*provisioner.ACME)
	if !ok || selected == nil || selected.GetID() != provisionerID {
		return "", fmt.Errorf("%w: role requires ACME provisioner %q", errMTCServices, provisionerID)
	}
	if selected.RequireEAB {
		return "", fmt.Errorf("%w: MTC role does not provide external account binding keys", errMTCServices)
	}
	return mtcAuthorityRole, nil
}
