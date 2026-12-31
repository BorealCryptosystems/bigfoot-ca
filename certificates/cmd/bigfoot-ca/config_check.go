// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/softkms"
)

type checkResult struct {
	Conflict          *admin.PolicyDiagnostic `json:"conflict,omitempty"`
	Valid             bool                    `json:"valid"`
	Issuer            string                  `json:"issuer,omitempty"`
	Role              string                  `json:"role,omitempty"`
	API               string                  `json:"api,omitempty"`
	ACME              string                  `json:"acme,omitempty"`
	ClientAuth        string                  `json:"clientAuth,omitempty"`
	CRL               bool                    `json:"crl"`
	Policies          []policyReport          `json:"provisioners,omitempty"`
	Incompatibilities []string                `json:"incompatibilities,omitempty"`
	Unknowns          []string                `json:"unknowns,omitempty"`
}

type policyReport struct {
	Name       string                       `json:"name"`
	Type       string                       `json:"type"`
	Origin     string                       `json:"origin"`
	Operations []string                     `json:"operations"`
	Methods    []string                     `json:"methods"`
	Signature  *provisioner.SignaturePolicy `json:"signaturePolicy,omitempty"`
	Challenges []provisioner.ACMEChallenge  `json:"challenges,omitempty"`
	KEM        *provisioner.KEMPolicy       `json:"kemPolicy,omitempty"`
	Limitation string                       `json:"limitation,omitempty"`
}

func (r *checkResult) inspect(p provisioner.Interface, auth *config.AuthConfig) {
	row := policyReport{Name: p.GetName(), Type: p.GetType().String(), Origin: "issuer defaults"}
	explicit := provisioner.SubjectPolicy(p)
	if row.Name == "" {
		r.Incompatibilities = append(r.Incompatibilities, "missing provisioner name")
	}
	switch v := p.(type) {
	case *provisioner.ACME:
		row.Challenges = v.EffectiveChallenges()
		row.KEM = v.KEMPolicy
		if explicit.AllowsOperation(provisioner.IssueX509) && r.Role != "revocation-only" {
			row.Methods = append(row.Methods, "acme-order")
			if v.KEMEnrollment != nil {
				row.Methods = append(row.Methods, v.KEMEnrollment.AllowedMethods...)
			}
		}
		row.Limitation = "An ACME order only proves issue, including replacement orders"
	case *provisioner.JWK:
		if v.Key == nil || !v.Key.Valid() || !v.Key.IsPublic() {
			r.Incompatibilities = append(r.Incompatibilities, "JWK requires a valid public key")
		}
		if explicit.AllowsOperation(provisioner.IssueX509) && r.Role != "revocation-only" {
			row.Methods = []string{"signed-request"}
		}
	default:
		row.Origin = "adapter"
		if explicit != nil {
			row.Signature = explicit
			row.Origin = "provisioner"
		}
		row.Limitation = provisioner.AdapterRestriction(p, r.Issuer, provisioner.IssueX509)
		if row.Limitation != "" {
			r.Policies = append(r.Policies, row)
			return
		}
		switch p.(type) {
		case *provisioner.X5C, *provisioner.OIDC, *provisioner.K8sSA, *provisioner.Nebula, *provisioner.AWS, *provisioner.GCP, *provisioner.Azure:
		case *provisioner.SCEP:
			if explicit.AllowsOperation(provisioner.IssueX509) && r.Role != "revocation-only" {
				row.Methods = []string{"scep-cms"}
				row.Operations = []string{"issue"}
			}
			row.Limitation = "CMS response and challenge depend on the SCEP service"
			r.Policies = append(r.Policies, row)
			return
		default:
			row.Limitation = "unrecognized_x509_adapter"
			r.Policies = append(r.Policies, row)
			return
		}
		if explicit.AllowsOperation(provisioner.IssueX509) && r.Role != "revocation-only" {
			row.Methods = []string{"signed-request"}
		}
		row.Limitation = "adapter credential, name policy and proof required"
	}
	if explicit != nil {
		row.Signature = explicit
		row.Origin = "provisioner"
	} else {
		row.Signature = new(provisioner.SignaturePolicy)
		for _, name := range provisioner.SignatureProfiles() {
			if provisioner.SignatureSubjectRestriction(p, r.Issuer, name, provisioner.IssueX509) == "" {
				row.Signature.AllowedProfiles = append(row.Signature.AllowedProfiles, name)
			}
		}
	}
	parent := auth.RenewalClaims()
	for _, op := range []provisioner.X509Operation{provisioner.IssueX509, provisioner.RenewX509, provisioner.RekeyX509, provisioner.RevokeX509} {
		if !provisioner.SupportsOperation(p, op) || !explicit.AllowsOperation(op) || r.Role == "revocation-only" && op != provisioner.RevokeX509 {
			continue
		}
		if provisioner.RenewalDisabled(p, op, parent) {
			continue
		}
		row.Operations = append(row.Operations, string(op))
	}
	r.Policies = append(r.Policies, row)
}

// Only public policy is copied to the report. Parser and provider errors
// may contain user-supplied credentials or URLs, so never echo raw errors.
func inspectConfiguration(path string) checkResult {
	var result checkResult
	c, err := config.LoadConfiguration(path)
	if err != nil {
		if diagnostic := mtcFamilyDiagnostic(err); diagnostic != "" {
			result.Incompatibilities = []string{diagnostic}
			return result
		}
		if errors.Is(err, config.ErrMTCAuthorityID) {
			result.Incompatibilities = []string{config.ErrMTCAuthorityID.Error()}
			return result
		}
		var conflict *provisioner.ConfigurationConflict
		if errors.As(err, &conflict) {
			result.Conflict = conflict.Diagnostic
			result.Incompatibilities = []string{conflict.Error()}
			return result
		}
		var refusal *capability.Error
		if errors.As(err, &refusal) && refusal.Code == capability.ProviderUnknownCode {
			// Only these fixed messages are safe to expose in both output formats.
			switch refusal.Reason {
			case softkms.CompositeOptionsReason, softkms.CompositeReferenceReason, softkms.CompositeManagerReason:
				result.Incompatibilities = []string{
					refusal.Reason + ". For a local composite key file, omit kms entirely. For SoftKMS, keep the generated kms and key fields together.",
				}
				return result
			}
		}
		result.Incompatibilities = []string{"cannot load configuration or incompatible issuer, listener, challenge or provisioner policy"}
		return result
	}
	if c.Restoration != "" {
		result.Incompatibilities = append(result.Incompatibilities, "restoration guard in effect, cold startup verification required")
	} else if err := c.Validate(); err != nil {
		diagnostic := mtcFamilyDiagnostic(err)
		if diagnostic == "" {
			diagnostic = "invalid authority, addresses, templates or service configuration"
		}
		result.Incompatibilities = append(result.Incompatibilities, diagnostic)
	} else if ca.CheckServiceConfiguration(c) != nil {
		result.Incompatibilities = append(result.Incompatibilities, "incompatible authority role, database, identity or service requirements")
	}
	auth := c.AuthorityConfig
	result.Role = "issuer"
	if auth.RevocationOnlyIssuerSHA256 != "" {
		result.Role = "revocation-only"
	}
	if c.MTC != nil {
		result.Role = "mtc"
	}
	if c.RAOperations != nil {
		result.Role = "ra"
	}
	result.Issuer = auth.X509Profile
	if result.Issuer == "" {
		result.Issuer = "classic"
	}
	result.API = c.Address
	result.ACME = c.ACMEAddress
	result.CRL = c.CRL.IsEnabled()
	tls, err := c.ResolveListenerTLS()
	if err != nil {
		result.Incompatibilities = append(result.Incompatibilities, "incompatible listener TLS settings")
	} else {
		result.ClientAuth = tls.ClientAuth.String()
		if !tls.ClientAuthExplicit {
			result.ClientAuth = "CA default"
		}
	}
	result.Unknowns = []string{"issuer material, live credentials, storage, rendered templates and proof verification require activation"}
	if auth.EnableAdmin {
		result.Unknowns = append(result.Unknowns, "administrative store not loaded, file policies only")
	}
	for _, p := range auth.Provisioners {
		result.inspect(p, auth)
	}
	result.Valid = len(result.Incompatibilities) == 0
	return result
}

func mtcFamilyDiagnostic(err error) string {
	for _, diagnostic := range []error{config.ErrMTCLogRange, config.ErrMTCFamilyBudget, config.ErrMTCSharedFamily} {
		if errors.Is(err, diagnostic) {
			return diagnostic.Error()
		}
	}
	return ""
}

func checkConfiguration(args []string, out io.Writer) error {
	var path string
	asJSON := false
	for _, arg := range args {
		switch {
		case arg == "--json" && !asJSON:
			asJSON = true
		case arg != "" && !strings.HasPrefix(arg, "-") && path == "":
			path = arg
		default:
			return errors.New("usage: bigfoot-ca config check [--json] <ca.json>")
		}
	}
	if path == "" {
		return errors.New("configuration file required")
	}
	result := inspectConfiguration(path)
	if asJSON {
		if err := json.NewEncoder(out).Encode(result); err != nil {
			return err
		}
	} else {
		var b strings.Builder
		fmt.Fprintf(&b, "Valid: %t\nRole: %s\nIssuer: %s\nAPI: %s\nACME: %s\nClient authentication: %s\nCRL: %t\n", result.Valid, result.Role, result.Issuer, result.API, result.ACME, result.ClientAuth, result.CRL)
		for _, row := range result.Policies {
			encoded, err := json.MarshalIndent(row, "", "  ")
			if err != nil {
				return err
			}
			fmt.Fprintf(&b, "Provisioner %q (%s)\n%s\n", row.Name, row.Origin, encoded)
		}
		for _, reason := range result.Incompatibilities {
			fmt.Fprintf(&b, "Incompatible: %s\n", reason)
		}
		for _, unknown := range result.Unknowns {
			fmt.Fprintf(&b, "Unverified: %s\n", unknown)
		}
		if _, err := io.WriteString(out, b.String()); err != nil {
			return err
		}
	}
	if !result.Valid {
		return errors.New("configuration check failed")
	}
	return nil
}
