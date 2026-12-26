// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/softcas"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
)

// The local runtime owns serial reservation and effect observation. A remote
// service or linked configuration has no qualified participant for that
// protocol. Refuse before database, KMS or remote client initialization;
// an external service must never silently fall back to a local signer.
func (a *Authority) validateManagedIssuerCAS() error {
	if a.issuerRuntime == nil {
		return nil
	}
	refused := &capability.Error{
		Code:   capability.ProviderUnknownCode,
		Reason: "managed issuers require a local CAS with bound effect observation",
	}
	if a.config == nil || a.config.AuthorityConfig == nil ||
		a.linkedCAToken != "" || !a.config.AuthorityConfig.Options.Is(casapi.SoftCAS) {
		return refused
	}
	if a.x509CAService != nil {
		// A provider-controlled Type() assertion is not proof of local behavior.
		software, ok := a.x509CAService.(*softcas.SoftCAS)
		if !ok || software == nil {
			return refused
		}
	}
	return nil
}
