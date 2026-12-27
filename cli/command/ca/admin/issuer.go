// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package admin

import (
	"encoding/json"
	"errors"
	"github.com/google/uuid"
	"net/url"
	"strconv"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/flags"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils/cautils"
)

func issuerCommand() cli.Command {
	return cli.Command{
		Name:  "issuer",
		Usage: "observe issuer state and administer locally staged revisions and subject-key incidents",
		Description: `These commands use the authenticated administration API and print JSON.
Read, validate, activate, declare and impact permissions are distinct.
Candidates and CA-key compromises remain local operations. A subject-key declaration
does not revoke a certificate. Status distinguishes revocation from CRL coverage.
Each command makes one target request, without retry, redirect or automatic pagination.
After an uncertain mutation, observe state; do not repeat the mutation.
Exit codes: 0 success, 1 local error, 2 refused, 3 unavailable (including activation
with failed cleanup), 4 unknown mutation outcome. Errors retain their public references.`,
		Subcommands: []cli.Command{
			issuerOperation("current", "read the public revision; --generation selects one certificate path", "generation"),
			issuerOperation("validate", "validate a candidate already staged locally without activation", "authority", "epoch", "expected-revision", "candidate"),
			issuerOperation("activate", "activate one locally staged candidate against the exact current revision", "authority", "epoch", "expected-revision", "candidate"),
			issuerOperation("compromise", "record a known subject-key compromise without revoking certificates", "id", "authority", "epoch", "revision", "issuance-id", "key-sha256", "component-sha256", "key-version"),
			issuerOperation("impacts", "read one impact page; pass the returned opaque cursor explicitly", "id", "issuance-id", "cursor"),
			issuerOperation("status", "read issuance and revocation/publication status without certificate DER", "issuance-id"),
		},
	}
}

func issuerOperation(name, usage string, parameters ...string) cli.Command {
	commandFlags := []cli.Flag{flags.AdminCert, flags.AdminKey, flags.AdminPasswordFile,
		flags.AdminSubject, flags.AdminProvisioner, flags.CaURL, flags.Root, flags.Context}
	for _, parameter := range parameters {
		commandFlags = append(commandFlags, cli.StringSliceFlag{Name: parameter, Usage: issuerParameterHelp(parameter)})
	}
	return cli.Command{Name: name, Usage: usage, Flags: commandFlags, Action: func(ctx *cli.Context) error {
		return issuerAction(ctx, name, parameters)
	}}
}

func issuerParameterHelp(name string) string {
	switch name {
	case "authority", "id", "issuance-id", "generation":
		return "Canonical nonzero UUID <reference>; supply once."
	case "candidate", "key-sha256", "component-sha256":
		return "Nonzero SHA-256 <digest>, 64 lowercase hexadecimal characters; supply once."
	case "cursor":
		return "Opaque <cursor> from the preceding page under the same authenticated identity."
	case "key-version":
		return "Current nonnegative key <version> from status; required, including zero."
	default:
		return "Positive integer <counter>, at most 9223372036854775807; supply once."
	}
}

func issuerValues(ctx *cli.Context, names []string) (map[string]string, error) {
	values := make(map[string]string, len(names))
	for _, name := range names {
		if !ctx.IsSet(name) {
			continue
		}
		occurrences, ok := ctx.Generic(name).(*cli.StringSlice)
		if !ok || len(occurrences.Value()) != 1 || occurrences.Value()[0] == "" {
			return nil, errors.New("issuer parameter --" + name + " must be supplied once with a nonempty value")
		}
		values[name] = occurrences.Value()[0]
	}
	return values, nil
}

func issuerCounter(values map[string]string, name string) (uint64, error) {
	s := values[name]
	n, err := strconv.ParseUint(s, 10, 63)
	if err != nil || strconv.FormatUint(n, 10) != s {
		return 0, errors.New("invalid or missing --" + name)
	}
	return n, nil
}

func issuerAction(ctx *cli.Context, operation string, names []string) error {
	if err := errs.NumberOfArguments(ctx, 0); err != nil {
		return err
	}
	values, err := issuerValues(ctx, names)
	if err != nil {
		return err
	}
	var selection ca.IssuerRevisionRequest
	var incident ca.KeyCompromiseRequest
	for _, name := range []string{"generation", "id", "issuance-id", "authority"} {
		if value, present := values[name]; present {
			id, err := uuid.Parse(value)
			if err != nil || id == uuid.Nil || id.String() != value {
				return errors.New("invalid --" + name)
			}
		}
	}
	if (operation == "status" || operation == "impacts") && values["issuance-id"] == "" {
		return errors.New("missing --issuance-id")
	}
	if operation == "impacts" {
		if values["id"] == "" {
			return errors.New("missing --id")
		}
		query := url.Values{"issuanceId": {values["issuance-id"]}}
		if values["cursor"] != "" {
			query.Set("cursor", values["cursor"])
		}
		if len(query.Encode()) > 4096 {
			return errors.New("impact query exceeds server limit")
		}
	}
	switch operation {
	case "validate", "activate":
		selection.Authority, selection.Candidate = values["authority"], values["candidate"]
		selection.Epoch, err = issuerCounter(values, "epoch")
		if err != nil {
			return err
		}
		selection.ExpectedRevision, err = issuerCounter(values, "expected-revision")
		if err != nil {
			return err
		}
		if err := selection.Validate(); err != nil {
			return err
		}
	case "compromise":
		incident = ca.KeyCompromiseRequest{ID: values["id"], Authority: values["authority"], IssuanceID: values["issuance-id"],
			KeySHA256: values["key-sha256"], ComponentSHA256: values["component-sha256"]}
		incident.Epoch, err = issuerCounter(values, "epoch")
		if err != nil {
			return err
		}
		incident.Revision, err = issuerCounter(values, "revision")
		if err != nil {
			return err
		}
		incident.KeyVersion, err = issuerCounter(values, "key-version")
		if err != nil {
			return err
		}
		if err := incident.Validate(); err != nil {
			return err
		}
	}
	// Credentials use the existing X5C or SLH proof path; no alternative
	// credential store, destination or authentication protocol is introduced.
	client, err := cautils.NewAdminClient(ctx)
	if err != nil {
		return err
	}
	requestCtx, stop := cautils.AdminCommandContext()
	defer stop()
	var result any
	switch operation {
	case "current":
		result, err = client.GetIssuerRevisionWithContext(requestCtx, values["generation"])
	case "validate":
		result, err = client.ValidateIssuerRevisionWithContext(requestCtx, selection)
	case "activate":
		result, err = client.ActivateIssuerRevisionWithContext(requestCtx, selection)
	case "compromise":
		result, err = client.DeclareKeyCompromiseWithContext(requestCtx, incident)
	case "impacts":
		result, err = client.GetKeyImpactsWithContext(requestCtx, values["id"], values["issuance-id"], values["cursor"])
	case "status":
		result, err = client.GetIssuanceStatusWithContext(requestCtx, values["issuance-id"])
	default:
		return errors.New("unknown issuer administration operation")
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(ctx.App.Writer).Encode(result)
}
