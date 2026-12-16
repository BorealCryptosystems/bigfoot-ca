// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"

	"golang.org/x/crypto/ssh"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
)

type slhProofV1SSHSignApplication struct {
	Subject          string                   `json:"subject"`
	PublicKey        []byte                   `json:"publicKey"`
	CertType         string                   `json:"certType,omitempty"`
	KeyID            string                   `json:"keyID,omitempty"`
	Principals       []string                 `json:"principals,omitempty"`
	ValidAfter       provisioner.TimeDuration `json:"validAfter,omitempty"`
	ValidBefore      provisioner.TimeDuration `json:"validBefore,omitempty"`
	AddUserPublicKey []byte                   `json:"addUserPublicKey,omitempty"`
	IdentityCSR      string                   `json:"identityCSR,omitempty"`
	TemplateData     json.RawMessage          `json:"templateData,omitempty"`
	SANs             []string                 `json:"sans,omitempty"`
	Step             *struct {
		SSH *provisioner.SignSSHOptions `json:"ssh,omitempty"`
	} `json:"step,omitempty"`
}

// SLHProofV1SSHSignDecision contains only request values bound to the verified
// v1 proof and current X5C authorization. The caller must use these exact
// keys, options and CSR for all outputs. Its slices are owned by this value.
type SLHProofV1SSHSignDecision struct {
	PublicKey        ssh.PublicKey
	AddUserPublicKey ssh.PublicKey
	IdentityCSR      *x509.CertificateRequest
	Options          provisioner.SignSSHOptions
	SignOptions      []provisioner.SignOption
	IdentityOptions  []provisioner.SignOption
}

// AuthorizeSSHSignWithSLHProofV1 validates the signed application and X5C
// proof, applies the existing SSH and optional identity provisioner policy,
// then reserves its replay identifier before any signature is produced.
func (a *Authority) AuthorizeSSHSignWithSLHProofV1(ctx context.Context,
	input SLHProofV1RenewRequest,
) (SLHProofV1SSHSignDecision, error) {
	if a == nil || a.config == nil {
		return SLHProofV1SSHSignDecision{}, errs.Unauthorized("X5C SSH proof is unavailable")
	}
	application, public, addUser, identity, tokenData, err :=
		a.parseSLHProofV1SSHSignApplicationGuarded(ctx, input.Request,
			a.config.EffectiveSLHProofPolicy().BodyBytes,
			a.config.EffectiveSLHProofPolicy().ApplicationBytes,
			a.config.EffectiveSLHProofPolicy().CSRDERBytes)
	if err != nil {
		return SLHProofV1SSHSignDecision{}, err
	}
	verified, err := a.verifySLHProofV1X5C(ctx, input, "sshSign", "ssh.sign")
	if err != nil {
		return SLHProofV1SSHSignDecision{}, err
	}
	sshOptions, err := verified.provisioner.AuthorizeSSHSignWithVerifiedCertificate(
		provisioner.X5CVerifiedSSHSignData{
			Leaf: verified.leaf, Subject: application.Subject,
			SSH: application.Step.SSH, TokenData: tokenData,
		})
	if err != nil {
		return SLHProofV1SSHSignDecision{}, err
	}
	var identityOptions []provisioner.SignOption
	if identity != nil {
		identityOptions, err = verified.provisioner.AuthorizeSignWithVerifiedCertificate(
			ctx, provisioner.X5CVerifiedSignData{
				Leaf: verified.leaf, Subject: application.Subject,
				SANs: application.SANs, TokenData: tokenData,
			})
		if err != nil {
			return SLHProofV1SSHSignDecision{}, err
		}
	}
	if err := a.reserveSLHProofV1X5C(ctx, input, verified); err != nil {
		return SLHProofV1SSHSignDecision{}, err
	}
	return SLHProofV1SSHSignDecision{
		PublicKey: public, AddUserPublicKey: addUser, IdentityCSR: identity,
		Options: provisioner.SignSSHOptions{
			CertType: application.CertType, KeyID: application.KeyID,
			Principals: application.Principals, ValidAfter: application.ValidAfter,
			ValidBefore: application.ValidBefore, TemplateData: application.TemplateData,
		},
		SignOptions: sshOptions, IdentityOptions: identityOptions,
	}, nil
}

func (a *Authority) parseSLHProofV1SSHSignApplicationGuarded(ctx context.Context,
	raw json.RawMessage, bodyLimit, applicationLimit, csrLimit int64,
) (slhProofV1SSHSignApplication, ssh.PublicKey, ssh.PublicKey,
	*x509.CertificateRequest, map[string]any, error) {
	release, err := a.acquireSLHProofValidation(ctx)
	if err != nil {
		return slhProofV1SSHSignApplication{}, nil, nil, nil, nil, err
	}
	defer release()
	return parseSLHProofV1SSHSignApplication(raw, bodyLimit,
		applicationLimit, csrLimit)
}

func parseSLHProofV1SSHSignApplication(raw json.RawMessage,
	bodyLimit, applicationLimit, csrLimit int64,
) (slhProofV1SSHSignApplication, ssh.PublicKey, ssh.PublicKey,
	*x509.CertificateRequest, map[string]any, error) {
	invalid := errs.BadRequest("invalid X5C SSH proof request")
	var empty slhProofV1SSHSignApplication
	if len(raw) == 0 || bodyLimit <= 0 || int64(len(raw)) > bodyLimit ||
		applicationLimit <= 0 || csrLimit <= 0 {
		return empty, nil, nil, nil, nil, invalid
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var application slhProofV1SSHSignApplication
	if decoder.Decode(&application) != nil || decoder.Decode(new(any)) != io.EOF ||
		application.Subject == "" || len(application.PublicKey) == 0 ||
		application.Step == nil || application.Step.SSH == nil ||
		!slhProofSSHApplicationWithinLimit(application, applicationLimit) {
		return empty, nil, nil, nil, nil, invalid
	}
	if application.CertType != "" && application.CertType != provisioner.SSHUserCert &&
		application.CertType != provisioner.SSHHostCert {
		return empty, nil, nil, nil, nil, invalid
	}
	public, err := ssh.ParsePublicKey(application.PublicKey)
	if err != nil {
		return empty, nil, nil, nil, nil, invalid
	}
	var addUser ssh.PublicKey
	if len(application.AddUserPublicKey) != 0 {
		addUser, err = ssh.ParsePublicKey(application.AddUserPublicKey)
		if err != nil {
			return empty, nil, nil, nil, nil, invalid
		}
	}
	var identity *x509.CertificateRequest
	if application.IdentityCSR != "" {
		block, trailing := pem.Decode([]byte(application.IdentityCSR))
		if block == nil || block.Type != "CERTIFICATE REQUEST" ||
			len(block.Headers) != 0 || len(bytes.TrimSpace(trailing)) != 0 ||
			int64(len(block.Bytes)) > csrLimit {
			return empty, nil, nil, nil, nil, invalid
		}
		identity, err = x509.ParseCertificateRequest(block.Bytes)
		if err != nil || identity.CheckSignature() != nil {
			return empty, nil, nil, nil, nil, invalid
		}
	}
	var tokenData map[string]any
	if json.Unmarshal(raw, &tokenData) != nil {
		return empty, nil, nil, nil, nil, invalid
	}
	return application, public, addUser, identity, tokenData, nil
}
