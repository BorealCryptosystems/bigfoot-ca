// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"encoding/json"
	"errors"
	"fmt"

	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin"
	adminNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/smallstep/linkedca"
	"github.com/smallstep/nosql/database"
)

// InitializeLocalAdministration creates the standalone administrative data for
// a new classical authority. It never enrolls an existing database. The first
// provisioner must be the JWK that authenticates the initial super administrator.
func InitializeLocalAdministration(cfg *config.Config, provisioners provisioner.List, subject string) (err error) {
	if cfg == nil || cfg.DB == nil || cfg.AuthorityConfig == nil ||
		(cfg.AuthorityConfig.DeploymentType != "" && cfg.AuthorityConfig.DeploymentType != "standalone") ||
		!cfg.AuthorityConfig.EnableAdmin || cfg.MTC != nil || cfg.RAOperations != nil || cfg.ACMEPoP != nil ||
		cfg.AuthorityConfig.RevocationOnlyIssuerSHA256 != "" || isSQLAuthorityStore(cfg.DB) ||
		len(cfg.AuthorityConfig.Provisioners) != 0 || len(cfg.AuthorityConfig.Admins) != 0 {
		return errors.New("initial administration requires a new local classic authority")
	}
	role, err := configuredAuthorityRole(cfg, &options{})
	if err != nil {
		return err
	}
	role.Version = 3
	encoded, err := json.Marshal(role)
	if err != nil {
		return err
	}
	limits, err := configuredOrderV3Limits(cfg.ACMEOrderLimits)
	if err != nil {
		return err
	}
	tx, _, err := acmeNoSQL.BuildEmptyOrdersV3Tx(limits, authorityRoleTable, authorityRoleKey, encoded)
	if err != nil {
		return err
	}
	if err := appendInitialProvisioners(tx, provisioners, subject, false); err != nil {
		return err
	}

	store, err := db.OpenForRole(cfg.DB)
	if err != nil {
		return err
	}
	defer func() {
		err = errors.Join(err, store.Shutdown())
	}()
	if err := ensureUnusedLocalAuthorityStore(store); err != nil {
		return err
	}
	if err := store.CreateTable(authorityRoleTable); err != nil {
		return err
	}
	if err := ensureEmptyLocalAuthorityTables(store); err != nil {
		return err
	}
	// DDL runs under the local store lock. A partial schema has no role and
	// must remain unusable. Only the final transaction publishes the data.
	for _, group := range [][][]byte{db.AuthorityTableNames(), adminNoSQL.TableNames(), acmeNoSQL.TableNames()} {
		for _, table := range group {
			if err := store.CreateTable(table); err != nil {
				return fmt.Errorf("prepare local authority table %s: %w", table, err)
			}
			if occupied, err := store.HasAny(table); err != nil || occupied {
				return fmt.Errorf("local authority table %s is occupied or unavailable", table)
			}
		}
	}
	if err := store.Update(tx); err != nil {
		return errors.New("initial administration commit is uncertain, inspect the store offline")
	}
	return ensureAuthorityRole(store, cfg, &options{})
}

// Publish immutable signature profiles with the authority role. A normal
// runtime connection never bootstraps these controls one row at a time.
func appendSharedSignatureProfiles(tx *database.Tx, cfg *config.Config) error {
	a := cfg.AuthorityConfig
	if a == nil || !a.EnableAdmin || a.ExclusiveSQLAdmin {
		return nil
	}
	for _, p := range a.Provisioners {
		if p == nil {
			return errors.New("missing initial provisioner")
		}
		if provisioner.SubjectPolicy(p) != nil {
			if cfg.HasIssuerPlan() || a.DeploymentType != "" && a.DeploymentType != "standalone" || len(a.Admins) != 0 {
				return errors.New("shared signature profiles require standalone initialization")
			}
			return appendInitialProvisioners(tx, a.Provisioners, authority.InitialAdminSubject, true)
		}
	}
	return nil
}

func appendInitialProvisioners(tx *database.Tx, provisioners provisioner.List, subject string, shared bool) error {
	initial := make([]*linkedca.Provisioner, 0, len(provisioners))
	for _, p := range provisioners {
		switch v := p.(type) {
		case *provisioner.JWK:
			if v == nil || v.Key == nil || !v.Key.Valid() || !v.Key.IsPublic() {
				return errors.New("invalid initial public JWK")
			}
		case *provisioner.ACME:
			if v == nil {
				return errors.New("missing initial ACME provisioner")
			}
		case *provisioner.SSHPOP:
			if v == nil {
				return errors.New("missing initial SSHPOP provisioner")
			}
		default:
			return errors.New("unsupported initial provisioner")
		}
		entry, err := authority.ProvisionerToLinkedca(p)
		if err != nil {
			return errors.New("cannot prepare initial provisioner")
		}
		if shared {
			if admin.HasProfileControls(entry) && !admin.SharedSignatureProfile(entry) {
				return errors.New("unsupported shared provisioner controls")
			}
			if policy := provisioner.SubjectPolicy(p); policy != nil {
				if err := policy.Validate(false); err != nil {
					return err
				}
			}
		}
		initial = append(initial, entry)
	}
	return adminNoSQL.AddInitialAdministration(tx, initial, subject)
}
