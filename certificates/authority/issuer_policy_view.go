// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import "github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"

func visiblePolicy(p decision.Policy) decision.Policy {
	row := p.Clone()
	if e := row.Exception; e != nil {
		e.Owner, e.Reason, e.RiskReference = "", "", ""
	}
	for i := range row.Exceptions {
		e := &row.Exceptions[i]
		e.Owner, e.Reason, e.RiskReference = "", "", ""
	}
	return row
}

func visibleRevocations(grants []RevocationGrant) []RevocationGrant {
	out := make([]RevocationGrant, len(grants))
	for i, grant := range grants {
		out[i] = RevocationGrant{Policy: visiblePolicy(grant.Policy), Self: grant.Self, Token: grant.Token}
	}
	return out
}
