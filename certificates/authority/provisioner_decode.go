package authority

import (
	"bytes"
	"encoding/json"
	"fmt"

	"github.com/pkg/errors"
	"github.com/smallstep/linkedca"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
)

// ProvisionerToCertificates converts the linkedca provisioner type to the certificates provisioner
// interface.
func ProvisionerToCertificates(p *linkedca.Provisioner) (provisioner.Interface, error) {
	claims, err := claimsToCertificates(p.Claims)
	if err != nil {
		return nil, err
	}

	details := p.Details.GetData()
	if details == nil {
		return nil, errors.New("provisioner does not have any details")
	}

	options := optionsToCertificates(p)

	switch d := details.(type) {
	case *linkedca.ProvisionerDetails_JWK:
		if d.JWK == nil || p.Type != linkedca.Provisioner_JWK {
			return nil, errors.New("invalid JWK provisioner details")
		}
		jwk := new(jose.JSONWebKey)
		if err := json.Unmarshal(d.JWK.PublicKey, &jwk); err != nil {
			return nil, errors.Wrap(err, "error unmarshaling public key")
		}
		return &provisioner.JWK{
			ID:              p.Id,
			Type:            p.Type.String(),
			Name:            p.Name,
			Key:             jwk,
			EncryptedKey:    string(d.JWK.EncryptedPrivateKey),
			SignaturePolicy: signatureToCertificates(d.JWK.SignaturePolicy),
			PolicyRevision:  d.JWK.PolicyRevision,
			Claims:          claims,
			Options:         options,
		}, nil
	case *linkedca.ProvisionerDetails_X5C:
		if d.X5C == nil || p.Type != linkedca.Provisioner_X5C {
			return nil, errors.New("invalid X5C provisioner details")
		}
		var roots []byte
		for i, root := range d.X5C.GetRoots() {
			if i > 0 {
				roots = append(roots, '\n')
			}
			roots = append(roots, root...)
		}
		return &provisioner.X5C{
			SignaturePolicy: signatureToCertificates(d.X5C.SignaturePolicy),
			PolicyRevision:  d.X5C.PolicyRevision,
			ID:              p.Id,
			Type:            p.Type.String(),
			Name:            p.Name,
			Roots:           roots,
			Claims:          claims,
			Options:         options,
		}, nil
	case *linkedca.ProvisionerDetails_K8SSA:
		if d.K8SSA == nil || p.Type != linkedca.Provisioner_K8SSA {
			return nil, errors.New("invalid K8SSA provisioner details")
		}
		var publicKeys []byte
		for i, k := range d.K8SSA.GetPublicKeys() {
			if i > 0 {
				publicKeys = append(publicKeys, '\n')
			}
			publicKeys = append(publicKeys, k...)
		}
		return &provisioner.K8sSA{
			SignaturePolicy: signatureToCertificates(d.K8SSA.SignaturePolicy),
			PolicyRevision:  d.K8SSA.PolicyRevision,
			ID:              p.Id,
			Type:            p.Type.String(),
			Name:            p.Name,
			PubKeys:         publicKeys,
			Claims:          claims,
			Options:         options,
		}, nil
	case *linkedca.ProvisionerDetails_SSHPOP:
		return &provisioner.SSHPOP{
			ID:     p.Id,
			Type:   p.Type.String(),
			Name:   p.Name,
			Claims: claims,
		}, nil
	case *linkedca.ProvisionerDetails_ACME:
		cfg := d.ACME
		if cfg == nil || p.Type != linkedca.Provisioner_ACME {
			return nil, errors.New("invalid ACME provisioner details")
		}
		return &provisioner.ACME{
			KEMEnrollment:               enrollmentToCertificates(cfg.KemEnrollment),
			KEMPolicy:                   kemToCertificates(cfg.KemPolicy),
			KEMRevision:                 cfg.KemRevision,
			SignaturePolicy:             signatureToCertificates(cfg.SignaturePolicy),
			PublicDNSOnly:               cfg.PublicDnsOnly,
			ReplacementIdentifierPolicy: cfg.ReplacementIdentifierPolicy,
			ID:                          p.Id,
			Type:                        p.Type.String(),
			Name:                        p.Name,
			ForceCN:                     cfg.ForceCn,
			TermsOfService:              cfg.TermsOfService,
			Website:                     cfg.Website,
			CaaIdentities:               cfg.CaaIdentities,
			RequireEAB:                  cfg.RequireEab,
			Challenges:                  challengesToCertificates(cfg.Challenges),
			AttestationFormats:          attestationFormatsToCertificates(cfg.AttestationFormats),
			AttestationRoots:            provisionerPEMToCertificates(cfg.AttestationRoots),
			Claims:                      claims,
			Options:                     options,
		}, nil
	case *linkedca.ProvisionerDetails_OIDC:
		if d.OIDC == nil || p.Type != linkedca.Provisioner_OIDC {
			return nil, errors.New("invalid OIDC provisioner details")
		}
		cfg := d.OIDC
		return &provisioner.OIDC{
			SignaturePolicy:       signatureToCertificates(d.OIDC.SignaturePolicy),
			PolicyRevision:        d.OIDC.PolicyRevision,
			ID:                    p.Id,
			Type:                  p.Type.String(),
			Name:                  p.Name,
			TenantID:              cfg.TenantId,
			ClientID:              cfg.ClientId,
			ClientSecret:          cfg.ClientSecret,
			ConfigurationEndpoint: cfg.ConfigurationEndpoint,
			Admins:                cfg.Admins,
			Domains:               cfg.Domains,
			Groups:                cfg.Groups,
			ListenAddress:         cfg.ListenAddress,
			Scopes:                cfg.Scopes,
			AuthParams:            cfg.AuthParams,
			Claims:                claims,
			Options:               options,
		}, nil
	case *linkedca.ProvisionerDetails_AWS:
		if d.AWS == nil || p.Type != linkedca.Provisioner_AWS {
			return nil, errors.New("invalid AWS provisioner details")
		}
		cfg := d.AWS
		instanceAge, err := parseInstanceAge(cfg.InstanceAge)
		if err != nil {
			return nil, err
		}
		return &provisioner.AWS{
			SignaturePolicy:        signatureToCertificates(d.AWS.SignaturePolicy),
			PolicyRevision:         d.AWS.PolicyRevision,
			ID:                     p.Id,
			Type:                   p.Type.String(),
			Name:                   p.Name,
			Accounts:               cfg.Accounts,
			DisableCustomSANs:      cfg.DisableCustomSans,
			DisableTrustOnFirstUse: cfg.DisableTrustOnFirstUse,
			InstanceAge:            instanceAge,
			Claims:                 claims,
			Options:                options,
		}, nil
	case *linkedca.ProvisionerDetails_GCP:
		if d.GCP == nil || p.Type != linkedca.Provisioner_GCP {
			return nil, errors.New("invalid GCP provisioner details")
		}
		cfg := d.GCP
		instanceAge, err := parseInstanceAge(cfg.InstanceAge)
		if err != nil {
			return nil, err
		}
		return &provisioner.GCP{
			SignaturePolicy:        signatureToCertificates(d.GCP.SignaturePolicy),
			PolicyRevision:         d.GCP.PolicyRevision,
			ID:                     p.Id,
			Type:                   p.Type.String(),
			Name:                   p.Name,
			ServiceAccounts:        cfg.ServiceAccounts,
			ProjectIDs:             cfg.ProjectIds,
			OrganizationID:         cfg.OrganizationId,
			DisableCustomSANs:      cfg.DisableCustomSans,
			DisableTrustOnFirstUse: cfg.DisableTrustOnFirstUse,
			DisableSSHCAUser:       cfg.DisableSshCaUser,
			DisableSSHCAHost:       cfg.DisableSshCaHost,
			InstanceAge:            instanceAge,
			Claims:                 claims,
			Options:                options,
		}, nil
	case *linkedca.ProvisionerDetails_Azure:
		if d.Azure == nil || p.Type != linkedca.Provisioner_AZURE {
			return nil, errors.New("invalid Azure provisioner details")
		}
		cfg := d.Azure
		return &provisioner.Azure{
			SignaturePolicy:        signatureToCertificates(d.Azure.SignaturePolicy),
			PolicyRevision:         d.Azure.PolicyRevision,
			ID:                     p.Id,
			Type:                   p.Type.String(),
			Name:                   p.Name,
			TenantID:               cfg.TenantId,
			ResourceGroups:         cfg.ResourceGroups,
			SubscriptionIDs:        cfg.SubscriptionIds,
			ObjectIDs:              cfg.ObjectIds,
			Audience:               cfg.Audience,
			DisableCustomSANs:      cfg.DisableCustomSans,
			DisableTrustOnFirstUse: cfg.DisableTrustOnFirstUse,
			Claims:                 claims,
			Options:                options,
		}, nil
	case *linkedca.ProvisionerDetails_SCEP:
		if d.SCEP == nil || p.Type != linkedca.Provisioner_SCEP {
			return nil, errors.New("invalid SCEP provisioner details")
		}
		cfg := d.SCEP
		s := &provisioner.SCEP{
			SignaturePolicy:               signatureToCertificates(d.SCEP.SignaturePolicy),
			PolicyRevision:                d.SCEP.PolicyRevision,
			ID:                            p.Id,
			Type:                          p.Type.String(),
			Name:                          p.Name,
			ForceCN:                       cfg.ForceCn,
			ChallengePassword:             cfg.Challenge,
			Capabilities:                  cfg.Capabilities,
			IncludeRoot:                   cfg.IncludeRoot,
			ExcludeIntermediate:           cfg.ExcludeIntermediate,
			MinimumPublicKeyLength:        int(cfg.MinimumPublicKeyLength),
			EncryptionAlgorithmIdentifier: int(cfg.EncryptionAlgorithmIdentifier),
			Claims:                        claims,
			Options:                       options,
		}
		if decrypter := cfg.GetDecrypter(); decrypter != nil {
			s.DecrypterCertificate = decrypter.Certificate
			s.DecrypterKeyPEM = decrypter.Key
			s.DecrypterKeyURI = decrypter.KeyUri
			s.DecrypterKeyPassword = string(decrypter.KeyPassword)
		}
		return s, nil
	case *linkedca.ProvisionerDetails_Nebula:
		if d.Nebula == nil || p.Type != linkedca.Provisioner_NEBULA {
			return nil, errors.New("invalid Nebula provisioner details")
		}
		var roots []byte
		for i, root := range d.Nebula.GetRoots() {
			if i > 0 && !bytes.HasSuffix(root, []byte{'\n'}) {
				roots = append(roots, '\n')
			}
			roots = append(roots, root...)
		}
		return &provisioner.Nebula{
			SignaturePolicy: signatureToCertificates(d.Nebula.SignaturePolicy),
			PolicyRevision:  d.Nebula.PolicyRevision,
			ID:              p.Id,
			Type:            p.Type.String(),
			Name:            p.Name,
			Roots:           roots,
			Claims:          claims,
			Options:         options,
		}, nil
	default:
		return nil, fmt.Errorf("provisioner %s not implemented", p.Type)
	}
}
