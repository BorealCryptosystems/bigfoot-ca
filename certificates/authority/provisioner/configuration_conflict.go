// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package provisioner

import (
	"fmt"
	"reflect"
)

// ConfigurationConflict is safe to report in the offline configuration
// checker. Only a quoted provisioner name and a fixed diagnostic are exposed.
type ConfigurationConflict struct {
	name   string
	reason string
}

func (e *ConfigurationConflict) Error() string {
	return fmt.Sprintf("provisioner %q: %s", e.name, e.reason)
}

// ValidateIdentities checks file identities without activating provisioners.
// The live collection indexes the final identities again at activation.
func (list List) ValidateIdentities() error {
	index := NewCollection(Audiences{})
	for _, p := range list {
		if p == nil || reflect.ValueOf(p).Kind() == reflect.Pointer && reflect.ValueOf(p).IsNil() {
			return &ConfigurationConflict{reason: "missing provisioner"}
		}
		if jwk, ok := p.(*JWK); ok && jwk.Key == nil {
			return &ConfigurationConflict{name: jwk.Name, reason: "JWK requires a public key"}
		}
		if err := index.indexIdentity(p); err != nil {
			return &ConfigurationConflict{name: p.GetName(), reason: err.Error()}
		}
	}
	return nil
}
