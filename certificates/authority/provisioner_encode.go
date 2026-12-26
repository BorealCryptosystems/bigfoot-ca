package authority

import (
	"encoding/json"
	"fmt"

	"github.com/pkg/errors"
	"github.com/smallstep/linkedca"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/cast"
)

// ProvisionerToLinkedca converts a provisioner.Interface to a
// linkedca.Provisioner type.
func ProvisionerToLinkedca(p provisioner.Interface) (*linkedca.Provisioner, error) {
	switch p := p.(type) {
	case *provisioner.JWK:
		x509Template, sshTemplate, webhooks, err := provisionerOptionsToLinkedca(p.Options)
		if err != nil {
			return nil, err
		}
		publicKey, err := json.Marshal(p.Key)
		if err != nil {
			return nil, errors.Wrap(err, "error marshaling key")
		}
		return &linkedca.Provisioner{
			Id:   p.ID,
			Type: linkedca.Provisioner_JWK,
			Name: p.GetName(),
			Details: &linkedca.ProvisionerDetails{
				Data: &linkedca.ProvisionerDetails_JWK{
					JWK: &linkedca.JWKProvisioner{
						PublicKey:           publicKey,
						EncryptedPrivateKey: []byte(p.EncryptedKey),
						SignaturePolicy:     signatureToLinkedca(p.SignaturePolicy),
						PolicyRevision:      p.PolicyRevision,
					},
				},
			},
			Claims:       claimsToLinkedca(p.Claims),
			X509Template: x509Template,
			SshTemplate:  sshTemplate,
			Webhooks:     webhooks,
		}, nil
	case *provisioner.OIDC:
		x509Template, sshTemplate, webhooks, err := provisionerOptionsToLinkedca(p.Options)
		if err != nil {
			return nil, err
		}
		return &linkedca.Provisioner{
			Id:   p.ID,
			Type: linkedca.Provisioner_OIDC,
			Name: p.GetName(),
			Details: &linkedca.ProvisionerDetails{
				Data: &linkedca.ProvisionerDetails_OIDC{
					OIDC: &linkedca.OIDCProvisioner{
						SignaturePolicy:       signatureToLinkedca(p.SignaturePolicy),
						PolicyRevision:        p.PolicyRevision,
						ClientId:              p.ClientID,
						ClientSecret:          p.ClientSecret,
						ConfigurationEndpoint: p.ConfigurationEndpoint,
						Admins:                p.Admins,
						Domains:               p.Domains,
						Groups:                p.Groups,
						ListenAddress:         p.ListenAddress,
						TenantId:              p.TenantID,
						Scopes:                p.Scopes,
						AuthParams:            p.AuthParams,
					},
				},
			},
			Claims:       claimsToLinkedca(p.Claims),
			X509Template: x509Template,
			SshTemplate:  sshTemplate,
			Webhooks:     webhooks,
		}, nil
	case *provisioner.GCP:
		x509Template, sshTemplate, webhooks, err := provisionerOptionsToLinkedca(p.Options)
		if err != nil {
			return nil, err
		}
		return &linkedca.Provisioner{
			Id:   p.ID,
			Type: linkedca.Provisioner_GCP,
			Name: p.GetName(),
			Details: &linkedca.ProvisionerDetails{
				Data: &linkedca.ProvisionerDetails_GCP{
					GCP: &linkedca.GCPProvisioner{
						SignaturePolicy:        signatureToLinkedca(p.SignaturePolicy),
						PolicyRevision:         p.PolicyRevision,
						ServiceAccounts:        p.ServiceAccounts,
						ProjectIds:             p.ProjectIDs,
						OrganizationId:         p.OrganizationID,
						DisableCustomSans:      p.DisableCustomSANs,
						DisableTrustOnFirstUse: p.DisableTrustOnFirstUse,
						DisableSshCaUser:       p.DisableSSHCAUser,
						DisableSshCaHost:       p.DisableSSHCAHost,
						InstanceAge:            p.InstanceAge.String(),
					},
				},
			},
			Claims:       claimsToLinkedca(p.Claims),
			X509Template: x509Template,
			SshTemplate:  sshTemplate,
			Webhooks:     webhooks,
		}, nil
	case *provisioner.AWS:
		x509Template, sshTemplate, webhooks, err := provisionerOptionsToLinkedca(p.Options)
		if err != nil {
			return nil, err
		}
		return &linkedca.Provisioner{
			Id:   p.ID,
			Type: linkedca.Provisioner_AWS,
			Name: p.GetName(),
			Details: &linkedca.ProvisionerDetails{
				Data: &linkedca.ProvisionerDetails_AWS{
					AWS: &linkedca.AWSProvisioner{
						SignaturePolicy:        signatureToLinkedca(p.SignaturePolicy),
						PolicyRevision:         p.PolicyRevision,
						Accounts:               p.Accounts,
						DisableCustomSans:      p.DisableCustomSANs,
						DisableTrustOnFirstUse: p.DisableTrustOnFirstUse,
						InstanceAge:            p.InstanceAge.String(),
					},
				},
			},
			Claims:       claimsToLinkedca(p.Claims),
			X509Template: x509Template,
			SshTemplate:  sshTemplate,
			Webhooks:     webhooks,
		}, nil
	case *provisioner.Azure:
		x509Template, sshTemplate, webhooks, err := provisionerOptionsToLinkedca(p.Options)
		if err != nil {
			return nil, err
		}
		return &linkedca.Provisioner{
			Id:   p.ID,
			Type: linkedca.Provisioner_AZURE,
			Name: p.GetName(),
			Details: &linkedca.ProvisionerDetails{
				Data: &linkedca.ProvisionerDetails_Azure{
					Azure: &linkedca.AzureProvisioner{
						SignaturePolicy:        signatureToLinkedca(p.SignaturePolicy),
						PolicyRevision:         p.PolicyRevision,
						TenantId:               p.TenantID,
						ResourceGroups:         p.ResourceGroups,
						SubscriptionIds:        p.SubscriptionIDs,
						ObjectIds:              p.ObjectIDs,
						Audience:               p.Audience,
						DisableCustomSans:      p.DisableCustomSANs,
						DisableTrustOnFirstUse: p.DisableTrustOnFirstUse,
					},
				},
			},
			Claims:       claimsToLinkedca(p.Claims),
			X509Template: x509Template,
			SshTemplate:  sshTemplate,
			Webhooks:     webhooks,
		}, nil
	case *provisioner.ACME:
		x509Template, sshTemplate, webhooks, err := provisionerOptionsToLinkedca(p.Options)
		if err != nil {
			return nil, err
		}
		return &linkedca.Provisioner{
			Id:   p.ID,
			Type: linkedca.Provisioner_ACME,
			Name: p.GetName(),
			Details: &linkedca.ProvisionerDetails{
				Data: &linkedca.ProvisionerDetails_ACME{
					ACME: &linkedca.ACMEProvisioner{
						KemEnrollment:               enrollmentToLinkedca(p.KEMEnrollment),
						KemPolicy:                   kemToLinkedca(p.KEMPolicy),
						KemRevision:                 p.KEMRevision,
						SignaturePolicy:             signatureToLinkedca(p.SignaturePolicy),
						PublicDnsOnly:               p.PublicDNSOnly,
						ReplacementIdentifierPolicy: p.ReplacementIdentifierPolicy,
						ForceCn:                     p.ForceCN,
						TermsOfService:              p.TermsOfService,
						Website:                     p.Website,
						CaaIdentities:               p.CaaIdentities,
						RequireEab:                  p.RequireEAB,
						Challenges:                  challengesToLinkedca(p.Challenges),
						AttestationFormats:          attestationFormatsToLinkedca(p.AttestationFormats),
						AttestationRoots:            provisionerPEMToLinkedca(p.AttestationRoots),
					},
				},
			},
			Claims:       claimsToLinkedca(p.Claims),
			X509Template: x509Template,
			SshTemplate:  sshTemplate,
			Webhooks:     webhooks,
		}, nil
	case *provisioner.X5C:
		x509Template, sshTemplate, webhooks, err := provisionerOptionsToLinkedca(p.Options)
		if err != nil {
			return nil, err
		}
		return &linkedca.Provisioner{
			Id:   p.ID,
			Type: linkedca.Provisioner_X5C,
			Name: p.GetName(),
			Details: &linkedca.ProvisionerDetails{
				Data: &linkedca.ProvisionerDetails_X5C{
					X5C: &linkedca.X5CProvisioner{
						SignaturePolicy: signatureToLinkedca(p.SignaturePolicy),
						PolicyRevision:  p.PolicyRevision,
						Roots:           provisionerPEMToLinkedca(p.Roots),
					},
				},
			},
			Claims:       claimsToLinkedca(p.Claims),
			X509Template: x509Template,
			SshTemplate:  sshTemplate,
			Webhooks:     webhooks,
		}, nil
	case *provisioner.K8sSA:
		x509Template, sshTemplate, webhooks, err := provisionerOptionsToLinkedca(p.Options)
		if err != nil {
			return nil, err
		}
		return &linkedca.Provisioner{
			Id:   p.ID,
			Type: linkedca.Provisioner_K8SSA,
			Name: p.GetName(),
			Details: &linkedca.ProvisionerDetails{
				Data: &linkedca.ProvisionerDetails_K8SSA{
					K8SSA: &linkedca.K8SSAProvisioner{
						SignaturePolicy: signatureToLinkedca(p.SignaturePolicy),
						PolicyRevision:  p.PolicyRevision,
						PublicKeys:      provisionerPEMToLinkedca(p.PubKeys),
					},
				},
			},
			Claims:       claimsToLinkedca(p.Claims),
			X509Template: x509Template,
			SshTemplate:  sshTemplate,
			Webhooks:     webhooks,
		}, nil
	case *provisioner.SSHPOP:
		return &linkedca.Provisioner{
			Id:   p.ID,
			Type: linkedca.Provisioner_SSHPOP,
			Name: p.GetName(),
			Details: &linkedca.ProvisionerDetails{
				Data: &linkedca.ProvisionerDetails_SSHPOP{
					SSHPOP: &linkedca.SSHPOPProvisioner{},
				},
			},
			Claims: claimsToLinkedca(p.Claims),
		}, nil
	case *provisioner.SCEP:
		x509Template, sshTemplate, webhooks, err := provisionerOptionsToLinkedca(p.Options)
		if err != nil {
			return nil, err
		}
		return &linkedca.Provisioner{
			Id:   p.ID,
			Type: linkedca.Provisioner_SCEP,
			Name: p.GetName(),
			Details: &linkedca.ProvisionerDetails{
				Data: &linkedca.ProvisionerDetails_SCEP{
					SCEP: &linkedca.SCEPProvisioner{
						SignaturePolicy:               signatureToLinkedca(p.SignaturePolicy),
						PolicyRevision:                p.PolicyRevision,
						ForceCn:                       p.ForceCN,
						Challenge:                     p.ChallengePassword,
						Capabilities:                  p.Capabilities,
						MinimumPublicKeyLength:        cast.Int32(p.MinimumPublicKeyLength),
						IncludeRoot:                   p.IncludeRoot,
						ExcludeIntermediate:           p.ExcludeIntermediate,
						EncryptionAlgorithmIdentifier: cast.Int32(p.EncryptionAlgorithmIdentifier),
						Decrypter: &linkedca.SCEPDecrypter{
							Certificate: p.DecrypterCertificate,
							Key:         p.DecrypterKeyPEM,
							KeyUri:      p.DecrypterKeyURI,
							KeyPassword: []byte(p.DecrypterKeyPassword),
						},
					},
				},
			},
			Claims:       claimsToLinkedca(p.Claims),
			X509Template: x509Template,
			SshTemplate:  sshTemplate,
			Webhooks:     webhooks,
		}, nil
	case *provisioner.Nebula:
		x509Template, sshTemplate, webhooks, err := provisionerOptionsToLinkedca(p.Options)
		if err != nil {
			return nil, err
		}
		return &linkedca.Provisioner{
			Id:   p.ID,
			Type: linkedca.Provisioner_NEBULA,
			Name: p.GetName(),
			Details: &linkedca.ProvisionerDetails{
				Data: &linkedca.ProvisionerDetails_Nebula{
					Nebula: &linkedca.NebulaProvisioner{
						SignaturePolicy: signatureToLinkedca(p.SignaturePolicy),
						PolicyRevision:  p.PolicyRevision,
						Roots:           provisionerPEMToLinkedca(p.Roots),
					},
				},
			},
			Claims:       claimsToLinkedca(p.Claims),
			X509Template: x509Template,
			SshTemplate:  sshTemplate,
			Webhooks:     webhooks,
		}, nil
	default:
		return nil, fmt.Errorf("provisioner %s not implemented", p.GetType())
	}
}
