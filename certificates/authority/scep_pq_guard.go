// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import "github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"

func rejectSCEPPostQuantumIssuer(profile string) error {
	if capability.IsMLDSA(profile) || capability.IsSLH(profile) ||
		capability.IsComposite(profile) {
		return &capability.Error{
			Code:   capability.NotIntegratedCode,
			Reason: "SCEP with a post-quantum issuer is not integrated",
		}
	}
	return nil
}
