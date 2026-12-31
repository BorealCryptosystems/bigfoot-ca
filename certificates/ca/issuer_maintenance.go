// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
)

// RefreshIssuerCRLs performs explicit local maintenance of the independently
// pinned, committed issuer revision. Stop every writer and protect the local
// configuration, signer files and their ancestors as for LoadIssuerService.
// It signs only lists due under the committed publication policies. Already
// staged DER is read back without another signature. An interrupted attempt
// without retained DER keeps its consumed number; a fresh publication uses a
// higher number, never the uncertain attempt. No listener, capability or
// future revision is activated. All resources are closed before success.
// An error may follow a completed publication; inspect durable state rather
// than interpreting an error as proof that no list was signed or published.
func RefreshIssuerCRLs(ctx context.Context, cfg *config.Config, filename string) (registry.Revision, error) {
	owned, err := loadIssuerService(ctx, cfg, filename, authority.RepairPublication, "")
	if err != nil {
		return registry.Revision{}, err
	}
	revision := owned.document.Revision
	if err := owned.Close(); err != nil {
		return registry.Revision{}, err
	}
	return revision, nil
}
