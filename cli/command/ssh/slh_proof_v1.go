// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ssh

import (
	"context"
	"crypto"
	"encoding/json"
	"encoding/pem"
	"errors"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	clientca "github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	cmdca "github.com/BorealCryptosystems/bigfoot-ca/cli/command/ca"
)

type slhProofV1SSHApplication struct {
	Subject          string            `json:"subject"`
	PublicKey        []byte            `json:"publicKey"`
	CertType         string            `json:"certType"`
	KeyID            string            `json:"keyID"`
	Principals       []string          `json:"principals"`
	ValidAfter       api.TimeDuration  `json:"validAfter"`
	ValidBefore      api.TimeDuration  `json:"validBefore"`
	AddUserPublicKey []byte            `json:"addUserPublicKey,omitempty"`
	IdentityCSR      string            `json:"identityCSR,omitempty"`
	TemplateData     json.RawMessage   `json:"templateData,omitempty"`
	SANs             []string          `json:"sans,omitempty"`
	Step             slhProofV1SSHStep `json:"step"`
}

type slhProofV1SSHStep struct {
	SSH provisioner.SignSSHOptions `json:"ssh"`
}

func slhProofV1SSHSign(ctx *cli.Context, client *clientca.Client,
	request *api.SSHSignRequest, subject string, chain [][]byte,
	signer crypto.Signer, maxBytes int64,
) (*api.SSHSignResponse, error) {
	if client == nil || request == nil || request.OTT != "" || subject == "" {
		return nil, errors.New("SLH SSH proof request is invalid")
	}
	application := slhProofV1SSHApplication{
		Subject: subject, PublicKey: request.PublicKey,
		CertType: request.CertType, KeyID: request.KeyID,
		Principals: request.Principals, ValidAfter: request.ValidAfter,
		ValidBefore:      request.ValidBefore,
		AddUserPublicKey: request.AddUserPublicKey,
		TemplateData:     request.TemplateData,
		Step: slhProofV1SSHStep{SSH: provisioner.SignSSHOptions{
			CertType: request.CertType, KeyID: request.KeyID,
			Principals: request.Principals,
			ValidAfter: request.ValidAfter, ValidBefore: request.ValidBefore,
		}},
	}
	if csr := request.IdentityCSR.CertificateRequest; csr != nil {
		if csr.CheckSignature() != nil {
			return nil, errors.New("SLH SSH identity CSR signature is invalid")
		}
		application.IdentityCSR = string(pem.EncodeToMemory(&pem.Block{
			Type: "CERTIFICATE REQUEST", Bytes: csr.Raw,
		}))
		application.SANs = csr.DNSNames
	}
	encoded, err := json.Marshal(application)
	if err != nil {
		return nil, errors.New("SLH SSH proof request cannot be encoded")
	}
	body, policy, err := cmdca.SLHProofV1Body(ctx, chain, signer,
		maxBytes, "sshSign", "ssh.sign", encoded)
	if err != nil {
		return nil, err
	}
	return client.SSHSignWithSLHProofV1(context.Background(), body,
		policy.BodyBytes, policy.ResponseBytes)
}
