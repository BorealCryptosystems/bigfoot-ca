// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package provisioner

import (
	"encoding/json"
	"errors"
	"io"

	"github.com/smallstep/linkedca"
	"github.com/urfave/cli"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/fileutil"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/step"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/flags"
)

// Context defaults may include both ca-config and ca-url. Only an explicit
// file selection may bypass authentication and select the offline writer.
func offlineConfigFlag() cli.StringFlag {
	f := flags.CaConfig
	f.EnvVar = step.IgnoreEnvVar
	return f
}

var (
	kemPolicyFlag              = cli.StringFlag{Name: "kem-policy", EnvVar: step.IgnoreEnvVar, Usage: "Set ACME kemEnrollment and kemPolicy from a JSON <file>."}
	signaturePolicyFlag        = cli.StringFlag{Name: "signature-policy", EnvVar: step.IgnoreEnvVar, Usage: "Set ACME or JWK signaturePolicy from a JSON <file> with allowedProfiles and optional operation, usage, RSA bit size and ECDSA curve restrictions. Unspecified restrictions are preserved on update."}
	disableKEMFlag             = cli.BoolFlag{Name: "disable-kem", EnvVar: step.IgnoreEnvVar, Usage: "Remove both KEM controls and disable KEM enrollment."}
	disableSignaturePolicyFlag = cli.BoolFlag{Name: "disable-signature-policy", EnvVar: step.IgnoreEnvVar, Usage: "Remove the subject profile allowlist and restore the default subject restrictions."}
)

// Fifteen KEM or forty-eight signature names fit comfortably within this limit.
const maxPolicyBytes = 16 << 10

func readPolicy(path string) ([]byte, error) {
	f, err := fileutil.OpenRegularReadOnly(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("expected regular profile policy file")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxPolicyBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxPolicyBytes {
		return nil, errors.New("profile policy file exceeds 16 KiB")
	}
	return b, nil
}

func applyProfileFlags(ctx *cli.Context, p *linkedca.Provisioner) error {
	setKEM, disableKEM := ctx.IsSet("kem-policy"), ctx.Bool("disable-kem")
	setSig, disableSig := ctx.IsSet("signature-policy"), ctx.Bool("disable-signature-policy")
	if !setKEM && !disableKEM && !setSig && !disableSig {
		return nil
	}
	ac, jwk := p.GetDetails().GetACME(), p.GetDetails().GetJWK()
	if setKEM && disableKEM || setSig && disableSig {
		return errors.New("cannot set and disable the same policy")
	}
	if (setKEM || disableKEM) && ac == nil {
		return errors.New("KEM policy requires an ACME provisioner")
	}
	if ac == nil && jwk == nil {
		return errors.New("signature policy requires ACME or JWK")
	}
	if setKEM {
		b, err := readPolicy(ctx.String("kem-policy"))
		if err != nil {
			return err
		}
		var fields map[string]json.RawMessage
		var input linkedca.ACMEProvisioner
		if json.Unmarshal(b, &fields) != nil || len(fields) != 2 || fields["kemEnrollment"] == nil || fields["kemPolicy"] == nil ||
			protojson.Unmarshal(b, &input) != nil || input.KemEnrollment == nil || input.KemPolicy == nil {
			return errors.New("expected exactly kemEnrollment and kemPolicy in profile policy file")
		}
		ac.KemEnrollment = input.KemEnrollment
		ac.KemPolicy = input.KemPolicy
	}
	if disableKEM {
		if ac.KemPolicy == nil {
			return errors.New("KEM enrollment is not configured")
		}
		ac.KemEnrollment = nil
		ac.KemPolicy = nil
		ac.DisableKem = true
	}
	if setSig || disableSig {
		var policy *linkedca.SignaturePolicy
		if setSig {
			b, err := readPolicy(ctx.String("signature-policy"))
			if err != nil {
				return err
			}
			previous := ac.GetSignaturePolicy()
			if jwk != nil {
				previous = jwk.GetSignaturePolicy()
			}
			policy, err = authority.ParseSignaturePolicy(b, previous)
			if err != nil {
				return err
			}
		}
		if disableSig && ac.GetSignaturePolicy() == nil && jwk.GetSignaturePolicy() == nil {
			return errors.New("signature policy is not configured")
		}
		if ac != nil {
			ac.SignaturePolicy = policy
			ac.DisableSignaturePolicy = disableSig
		} else {
			jwk.SignaturePolicy = policy
			jwk.DisableSignaturePolicy = disableSig
		}
	}
	converted, err := authority.ProvisionerToCertificates(p)
	if err != nil {
		return err
	}
	// The authority separately checks its actual issuer before accepting a write.
	switch cfg := converted.(type) {
	case *provisioner.ACME:
		if err := cfg.ValidateKEMPolicy(true); err != nil {
			return err
		}
		return cfg.ValidateSignaturePolicy()
	case *provisioner.JWK:
		return cfg.SignaturePolicy.Validate(true)
	default:
		return errors.New("unsupported provisioner profile policy")
	}
}
