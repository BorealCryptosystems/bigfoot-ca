// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/stretchr/testify/require"
)

func TestServiceConfigurationBoundaries(t *testing.T) {
	t.Run("MTC", func(t *testing.T) {
		c := mtcFamilyInitConfig(t, "bbolt")
		c.DB = nil
		require.ErrorContains(t, CheckServiceConfiguration(c), "requires persistent database")
	})
	t.Run("KEM", func(t *testing.T) {
		p := &provisioner.ACME{KEMEnrollment: &provisioner.KEMEnrollment{}}
		c := &config.Config{AuthorityConfig: &config.AuthConfig{Provisioners: provisioner.List{p}}}
		require.ErrorContains(t, CheckServiceConfiguration(c), "requires a configured acmePoP")
	})
	t.Run("SLH", func(t *testing.T) {
		c := &config.Config{AuthorityConfig: &config.AuthConfig{SLHProof: &config.SLHProofOptions{Enabled: true}}}
		require.ErrorContains(t, CheckServiceConfiguration(c), "authorityId")
	})
	t.Run("SCEP", func(t *testing.T) {
		c := &config.Config{DB: &db.Config{Type: "bbolt"}, InsecureAddress: "127.0.0.1:9000", RequireClientCertificate: true, AuthorityConfig: &config.AuthConfig{Provisioners: provisioner.List{&provisioner.SCEP{}}}}
		require.ErrorContains(t, CheckServiceConfiguration(c), "cannot serve SCEP")
	})
	t.Run("RA", func(t *testing.T) {
		c := &config.Config{RAOperations: &config.RAOperationsConfig{}}
		require.ErrorContains(t, validateServiceRequirements(c, classicAuthorityRole, config.ListenerTLS{ClientAuth: tls.NoClientCert}, &options{}), "RA requires")
	})
}

func TestUnavailableIssuerCurrent(t *testing.T) {
	var service IssuerService
	response := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/admin/issuer-revisions/current", nil)
	service.synchronizeRequests(false)(http.NewServeMux()).ServeHTTP(response, req)
	require.Equal(t, http.StatusServiceUnavailable, response.Code)
	require.Equal(t, "no-store", response.Header().Get("Cache-Control"))
	require.JSONEq(t, `{"status":503,"message":"Service Unavailable"}`, response.Body.String())
}
