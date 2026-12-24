// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"errors"
	"net/url"
	"strings"

	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/maintenancecli"
)

// OfflinePoPOptions selects existing, owner-only files by absolute path.
// For SQL, the maintenance configuration must target the same authority
// database using a distinct login. All writer logins must be excluded.
type OfflinePoPOptions struct {
	CAConfig             string
	OrderFile            string
	MaintenanceConfig    string
	MaintenancePrincipal string
	WriterPrincipals     []string
}

var (
	ErrPoPInspectionRefused     = errors.New("POP_REFUSED: invalid configuration or protected reference")
	ErrPoPInspectionUnavailable = errors.New("POP_UNAVAILABLE: exclusive verified snapshot unavailable")
)

// ReadOfflinePoPStatus opens an existing store under the same exclusion rules
// as the offline order audit. It never starts the CA or prepares a repair.
func ReadOfflinePoPStatus(ctx context.Context, opts OfflinePoPOptions) (*acmeNoSQL.PoPStatus, error) {
	cfg, err := maintenancecli.LoadOwnerOnlyCAConfig(opts.CAConfig)
	if err != nil || cfg.DB == nil || cfg.ACMEPoP == nil || cfg.MTC != nil ||
		cfg.SkipValidation || cfg.Validate() != nil {
		return nil, ErrPoPInspectionRefused
	}
	var name, id string
	if opts.OrderFile != "" {
		raw, err := maintenancecli.ReadOwnerOnlyFile(opts.OrderFile, 4096)
		if err != nil {
			return nil, ErrPoPInspectionRefused
		}
		ref := strings.TrimSuffix(strings.TrimSuffix(string(raw), "\n"), "\r")
		name, id, err = offlinePoPReference(cfg.ACMEPublicURL, ref)
		if err != nil {
			return nil, err
		}
	}
	var maintenance *V3IndexSQLMaintenance
	if isSQLAuthorityStore(cfg.DB) {
		privileged, err := maintenancecli.LoadOwnerOnlyCAConfig(opts.MaintenanceConfig)
		if err != nil || privileged.DB == nil || opts.MaintenancePrincipal == "" || len(opts.WriterPrincipals) == 0 {
			return nil, ErrPoPInspectionRefused
		}
		maintenance = &V3IndexSQLMaintenance{
			Database:         privileged.DB,
			Principal:        opts.MaintenancePrincipal,
			WriterPrincipals: opts.WriterPrincipals,
		}
	} else if opts.MaintenanceConfig != "" || opts.MaintenancePrincipal != "" || len(opts.WriterPrincipals) != 0 {
		return nil, ErrPoPInspectionRefused
	}
	if maintenance == nil && cfg.DB.ValueDir != "" {
		if _, err := maintenancecli.PrivateDirectory(cfg.DB.ValueDir); err != nil {
			return nil, ErrPoPInspectionRefused
		}
	}
	var status *acmeNoSQL.PoPStatus
	err = auditV3IndexOffline(ctx, cfg, maintenance, func(store *acmeNoSQL.DB) error {
		var inspectErr error
		status, inspectErr = store.InspectPoPOffline(ctx, cfg.ACMEPoP, name, id)
		return inspectErr
	})
	if err != nil || status == nil {
		return nil, ErrPoPInspectionUnavailable
	}
	return status, nil
}

func offlinePoPReference(origin, ref string) (string, string, error) {
	u, err := url.Parse(ref)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil ||
		origin != "https://"+u.Host || ref != origin+u.EscapedPath() {
		return "", "", ErrPoPInspectionRefused
	}
	path := strings.TrimPrefix(u.EscapedPath(), "/2.0/")
	if strings.HasPrefix(u.EscapedPath(), "/acme/") {
		path = u.EscapedPath()[1:]
	}
	parts := strings.Split(path, "/")
	if len(parts) != 4 || parts[0] != "acme" || parts[2] != "order" || !validOfflineOrderID(parts[3]) {
		return "", "", ErrPoPInspectionRefused
	}
	name, err := url.PathUnescape(parts[1])
	if err != nil || name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\\?#%\x00\r\n") ||
		url.PathEscape(name) != parts[1] {
		return "", "", ErrPoPInspectionRefused
	}
	return name, parts[3], nil
}
