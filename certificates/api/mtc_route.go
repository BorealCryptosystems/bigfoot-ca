// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

// RouteMTC exposes only the read operations shared with an MTC authority.
// Certificate mutations are handled by the designated ACME provisioner.
func RouteMTC(r Router) {
	r.MethodFunc("GET", "/version", Version)
	r.MethodFunc("GET", "/health", Health)
	r.MethodFunc("GET", "/root/{sha}", Root)
	r.MethodFunc("GET", "/crl", CRL)
	r.MethodFunc("GET", "/provisioners", Provisioners)
	r.MethodFunc("GET", "/roots", Roots)
	r.MethodFunc("GET", "/roots.pem", RootsPEM)
	r.MethodFunc("GET", "/intermediates", Intermediates)
	r.MethodFunc("GET", "/intermediates.pem", IntermediatesPEM)
	r.MethodFunc("GET", "/federation", Federation)
}
