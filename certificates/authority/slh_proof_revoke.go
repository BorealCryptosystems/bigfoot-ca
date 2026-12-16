// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"math/big"

	"golang.org/x/crypto/ocsp"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
)

type slhProofV1RevokeApplication struct {
	Serial     string `json:"serial"`
	ReasonCode int    `json:"reasonCode"`
	Reason     string `json:"reason"`
	Passive    bool   `json:"passive"`
}

// RevokeWithSLHProofV1 revokes a serial number selected by the signed
// request after the X5C proof, path and provisioner have been validated.
// It uses the existing passive revocation and CRL path; the proof is never
// handled as an inherited x5cInsecure OTT or as an mTLS peer certificate.
func (a *Authority) RevokeWithSLHProofV1(ctx context.Context,
	input SLHProofV1RenewRequest,
) (*RevokeOptions, error) {
	if a != nil && a.mtcRole {
		return nil, errs.Forbidden("classical revocation is unavailable in an MTC authority")
	}
	if a == nil || a.config == nil {
		return nil, errs.Unauthorized("X5C proof revocation is unavailable")
	}
	application, err := parseSLHProofV1RevokeApplication(input.Request,
		a.config.EffectiveSLHProofPolicy().BodyBytes)
	if err != nil {
		return nil, err
	}
	verified, err := a.verifySLHProofV1X5C(ctx, input, "revoke", "x509.revoke")
	if err != nil {
		return nil, err
	}
	if err := a.reserveSLHProofV1X5C(ctx, input, verified); err != nil {
		return nil, err
	}
	options := &RevokeOptions{
		Serial: application.Serial, Reason: application.Reason,
		ReasonCode: application.ReasonCode, PassiveOnly: true,
		verifiedSLHProofProvisionerID: verified.provisioner.GetID(),
		verifiedSLHProofTokenID:       verified.claims.ID,
	}
	ctx = provisioner.NewContextWithMethod(ctx, provisioner.RevokeMethod)
	if err := a.Revoke(ctx, options); err != nil {
		return nil, err
	}
	return options, nil
}

func parseSLHProofV1RevokeApplication(raw json.RawMessage, maxBytes int64,
) (slhProofV1RevokeApplication, error) {
	invalid := errs.BadRequest("invalid X5C proof revocation request")
	if len(raw) == 0 || maxBytes <= 0 || int64(len(raw)) > maxBytes {
		return slhProofV1RevokeApplication{}, invalid
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var application slhProofV1RevokeApplication
	if err := decoder.Decode(&application); err != nil ||
		decoder.Decode(new(any)) != io.EOF || application.Serial == "" ||
		application.ReasonCode < ocsp.Unspecified ||
		application.ReasonCode > ocsp.AACompromise || !application.Passive {
		return slhProofV1RevokeApplication{}, invalid
	}
	serial, valid := new(big.Int).SetString(application.Serial, 0)
	if !valid {
		return slhProofV1RevokeApplication{}, invalid
	}
	application.Serial = serial.String()
	return application, nil
}
