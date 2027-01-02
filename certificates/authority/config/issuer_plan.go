// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	cas "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/apiv1"
)

// ErrIssuerPlan does not echo key references, credentials or configuration.
var ErrIssuerPlan = errors.New("invalid or inconsistent issuer plan")

// IssuerInputs supplies the independently registered identity for a legacy
// single-issuer file. TokenInstance identifies its configured PKCS#11 manager.
// Explicit plans carry their own identities and reject both overrides.
type IssuerInputs struct {
	Primary       registry.IssuerSpec
	TokenInstance registry.Digest
}

// IssuerPlan is an offline selection. It does not retain provider credentials
// or confer signing authority. A generation is never inferred from a filename.
type IssuerPlan struct {
	spec      registry.RevisionSpec
	authority uuid.UUID
	roots     []string
	single    *singleSelection
}

type singleSelection struct {
	certificate string
	key         string
	provider    *apiv1.Options
	token       registry.Digest
}

// Spec returns an independent copy of the public selection.
func (p *IssuerPlan) Spec() registry.RevisionSpec {
	if p == nil {
		return registry.RevisionSpec{}
	}
	out := registry.RevisionSpec{
		MaxPopulationPrincipals: p.spec.MaxPopulationPrincipals,
		Issuers:                 slices.Clone(p.spec.Issuers),
		Bindings:                slices.Clone(p.spec.Bindings),
	}
	for i := range out.Bindings {
		out.Bindings[i].Allowed = slices.Clone(out.Bindings[i].Allowed)
		out.Bindings[i].Principals = slices.Clone(out.Bindings[i].Principals)
	}
	return out
}

// ParseIssuerPlan normalizes an existing single-issuer configuration or an
// explicit issuers/issuerBindings pair from ca.json. It performs no key or
// store I/O. The caller must validate the configuration file's ownership.
// Preparation and service configuration validation are separate operations.
func ParseIssuerPlan(data []byte, filename string, inputs IssuerInputs) (*IssuerPlan, error) {
	if len(data) > MaxConfigurationFileSize || !utf8.Valid(data) {
		return nil, ErrIssuerPlan
	}
	top, err := issuerObject(data, false, "root", "crt", "key", "kms", "authority", "issuers", "issuerBindings", "maxPopulationPrincipals", "raOperations")
	if err != nil {
		return nil, err
	}
	var auth issuerFields
	if raw := top["authority"]; raw != nil {
		auth, err = issuerObject(raw, false, "authorityId", "type", "x509Profile", "revocationOnlyIssuerSHA256", "provisioners")
		if err != nil {
			return nil, err
		}
	}
	// The ordinary provisioner decoder skips unsupported types for SDK
	// compatibility. An offline selection must account for every entry.
	var count int
	if raw := auth["provisioners"]; raw != nil {
		declared, err := issuerList(raw, registry.MaxPlanBindings, func(item []byte) (struct{}, error) {
			_, err := issuerObject(item, false, "type", "name", "id")
			return struct{}{}, err
		})
		if err != nil {
			return nil, err
		}
		count = len(declared)
	}
	if raw := top["kms"]; raw != nil {
		if _, err := issuerObject(raw, false, "type", "uri"); err != nil {
			return nil, err
		}
	}
	p := new(IssuerPlan)
	if raw := top["maxPopulationPrincipals"]; raw != nil {
		if p.spec.MaxPopulationPrincipals, err = populationLimit(raw); err != nil {
			return nil, err
		}
	}
	if auth["authorityId"] != nil {
		if p.authority, err = issuerUUID(auth["authorityId"]); err != nil {
			return nil, err
		}
	}
	var cfg *Config
	if top["issuers"] != nil || top["issuerBindings"] != nil {
		if inputs != (IssuerInputs{}) || top["crt"] != nil || top["key"] != nil || top["kms"] != nil ||
			auth["x509Profile"] != nil || auth["revocationOnlyIssuerSHA256"] != nil {
			return nil, ErrIssuerPlan
		}
		cfg, err = p.explicit(top)
	} else {
		cfg, err = ParseConfigurationBytes(data, filename)
		if err == nil {
			err = p.legacy(cfg, inputs)
		}
	}
	if err == errPrincipalLimit {
		return nil, err
	}
	if err != nil || cfg.Root.HasEmpties() || len(cfg.Root) > composite.MaxTransportCertificates ||
		cfg.MTC != nil || !cfg.AuthorityConfig.Options.Is(cas.SoftCAS) ||
		len(cfg.AuthorityConfig.Provisioners) != count || registry.ValidateRevisionSpec(p.spec) != nil {
		return nil, ErrIssuerPlan
	}
	if !p.checkBindings(cfg) {
		return nil, ErrIssuerPlan
	}
	p.roots = slices.Clone(cfg.Root)
	return p, nil
}

func (p *IssuerPlan) explicit(top issuerFields) (*Config, error) {
	var err error
	p.spec.Issuers, err = issuerList(top["issuers"], registry.MaxPlanIssuers, issuerSpec)
	if err != nil {
		return nil, err
	}
	p.spec.Bindings, err = issuerList(top["issuerBindings"], registry.MaxPlanBindings, func(raw []byte) (registry.IssuerBinding, error) {
		return issuerBinding(raw, p.spec.PrincipalLimit())
	})
	if err != nil {
		return nil, err
	}
	delete(top, "issuers")
	delete(top, "issuerBindings")
	data, err := json.Marshal(top)
	if err != nil || checkProfileJSON(bytes.NewReader(data)) != nil {
		return nil, ErrIssuerPlan
	}
	var cfg Config
	if json.Unmarshal(data, &cfg) != nil {
		return nil, ErrIssuerPlan
	}
	cfg.Init()
	if _, err = cfg.ResolveListenerTLS(); err != nil || cfg.AuthorityConfig.Provisioners.ValidateIdentities() != nil || cfg.ValidateRAOperations() != nil {
		return nil, ErrIssuerPlan
	}
	return &cfg, nil
}

func serviceProfile(a decision.Algorithm) string {
	switch a.Name {
	case "RSA", "ECDSA", "Ed25519":
		return "classic"
	default:
		return a.Name
	}
}

func (p *IssuerPlan) legacy(cfg *Config, inputs IssuerInputs) error {
	v := inputs.Primary
	if cfg.IntermediateCert == "" || cfg.IntermediateKey == "" || v.ContinuityFrom != uuid.Nil || v.MaxAgeSeconds != 0 {
		return ErrIssuerPlan
	}
	requested := cfg.AuthorityConfig.X509Profile
	if requested == "" {
		requested = "classic"
	}
	if requested != serviceProfile(v.Profile) {
		return ErrIssuerPlan
	}
	state := decision.Active
	if pin := cfg.AuthorityConfig.RevocationOnlyIssuerSHA256; pin != "" {
		if pin != hex.EncodeToString(v.Path.Version[:]) {
			return ErrIssuerPlan
		}
		state = decision.RevocationOnly
	}
	if v.State != 0 && v.State != state {
		return ErrIssuerPlan
	}
	v.State = state
	sel := &singleSelection{certificate: cfg.IntermediateCert, key: cfg.IntermediateKey, token: inputs.TokenInstance}
	if cfg.KMS != nil {
		kind, err := cfg.KMS.GetType()
		if err != nil || cfg.KMS.Validate() != nil || (kind != apiv1.SoftKMS && kind != apiv1.PKCS11) {
			return ErrIssuerPlan
		}
		sel.provider = &apiv1.Options{Type: kind}
	}
	if (sel.provider != nil && sel.provider.Type == apiv1.PKCS11) != (sel.token != (registry.Digest{})) {
		return ErrIssuerPlan
	}
	p.single = sel
	p.spec.Issuers = []registry.IssuerSpec{v}
	if v.State == decision.Active {
		for _, prov := range cfg.AuthorityConfig.Provisioners {
			if prov.GetType() == provisioner.TypeSSHPOP {
				continue
			}
			p.spec.Bindings = append(p.spec.Bindings, registry.IssuerBinding{
				Protocol: issuerProtocol(prov), Provisioner: prov.GetID(), Fixed: v.Path.Generation,
			})
		}
		if cfg.RAOperations != nil {
			p.spec.Bindings = append(p.spec.Bindings, registry.IssuerBinding{
				Protocol: registry.RA, Provisioner: cfg.RAOperations.Provisioner, Fixed: v.Path.Generation,
			})
		}
	}
	return nil
}

func issuerProtocol(p provisioner.Interface) registry.Protocol {
	if p.GetType() == provisioner.TypeACME {
		return registry.ACME
	}
	return registry.Native
}

// An assignment selects an issuer for a configured adapter. It never
// creates the provisioner or grants an operation. Unassigned means denied.
func (p *IssuerPlan) checkBindings(cfg *Config) bool {
	profiles := make(map[uuid.UUID]string)
	for _, v := range p.spec.Issuers {
		profiles[v.Path.Generation] = serviceProfile(v.Profile)
		if cfg.CRL.IsEnabled() && v.CRLScope == (registry.Digest{}) {
			return false
		}
	}
	adapters := make(map[string]provisioner.Interface)
	for _, prov := range cfg.AuthorityConfig.Provisioners {
		if prov.GetType() != provisioner.TypeSSHPOP {
			adapters[prov.GetID()] = prov
		}
	}
	for _, binding := range p.spec.Bindings {
		if binding.Protocol == registry.RA {
			if cfg.RAOperations == nil || cfg.RAOperations.Provisioner != binding.Provisioner || profiles[binding.Fixed] != "classic" || len(binding.Principals) != 0 {
				return false
			}
			continue
		}
		prov := adapters[binding.Provisioner]
		if prov == nil || issuerProtocol(prov) != binding.Protocol {
			return false
		}
		switch prov.GetType() {
		case provisioner.TypeJWK, provisioner.TypeX5C, provisioner.TypeOIDC, provisioner.TypeK8sSA, provisioner.TypeACME:
		case provisioner.TypeSCEP:
			// A shared challenge does not distinguish authenticated populations.
			if len(binding.Principals) != 0 {
				return false
			}
		default:
			return false
		}
		if prov.GetType() != provisioner.TypeJWK && binding.Fixed == uuid.Nil {
			return false
		}
		targets := binding.Allowed
		if binding.Fixed != uuid.Nil {
			targets = []uuid.UUID{binding.Fixed}
		}
		for _, id := range targets {
			settings := provisioner.Config{
				X509Profile: profiles[id], SLHProofActive: cfg.SLHProofActive(), Claims: cfg.AuthorityConfig.RenewalClaims(),
			}
			if settings.ValidateAdapterSettings(prov) != nil {
				return false
			}
			if acme, ok := prov.(*provisioner.ACME); ok && acme.ValidateProfileSettings(capability.IsComposite(profiles[id])) != nil {
				return false
			}
		}
	}
	return true
}
