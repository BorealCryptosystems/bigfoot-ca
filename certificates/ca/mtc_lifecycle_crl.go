// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"errors"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
)

// A nil reader denotes the explicitly selected authority publication. The
// authority is bound during service attachment. File mode never falls back to
// that publication and does not cache bytes or use modification times as trust.
func loadMTCLifecycleCRLSource(selected *config.MTCLifecycleConfig) (func(int) ([]byte, error), error) {
	if selected == nil {
		return nil, errMTCServices
	}
	if selected.TrustMode != "generation" {
		if selected.CRLSource != "" || selected.CRLFile != "" {
			return nil, errors.New("MTC CRL source requires generation lifecycle")
		}
		return nil, nil
	}
	switch selected.CRLSource {
	case "published":
		if selected.CRLFile != "" {
			return nil, errors.New("MTC published CRL source refuses a file")
		}
		return nil, nil
	case "file":
		if selected.CRLFile == "" {
			return nil, errors.New("MTC file CRL source requires a path")
		}
		path := selected.CRLFile
		return func(maximum int) ([]byte, error) { return readMTCFile(path, maximum) }, nil
	default:
		return nil, errors.New("MTC generation lifecycle requires an explicit CRL source")
	}
}
