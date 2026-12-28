// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package cautils

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

// NewCRLPublicationClient selects only the explicit public distribution URL.
// Service identities and ambient CLI contexts never authorize this destination.
func NewCRLPublicationClient(location, root string, target *composite.RevocationTarget) (*ca.Client, error) {
	if err := ca.ValidateCRLPublicationURL(location, target); err != nil {
		return nil, err
	}
	options := []ca.ClientOption{ca.WithNoDefaultIdentity(), ca.WithTimeout(300 * time.Second)}
	if strings.HasPrefix(location, "https://") {
		if root == "" {
			return nil, errors.New("an HTTPS publication URL requires --root")
		}
		options = append(options, ca.WithRootFile(root))
	} else {
		options = append(options, ca.WithTransport(&http.Transport{Proxy: http.ProxyFromEnvironment}))
	}
	return ca.NewClient(location, options...)
}
