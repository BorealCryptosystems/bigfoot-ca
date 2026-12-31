// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strconv"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	sdk "github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/command"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/step"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/ui"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/flags"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils/cautils"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/urfave/cli"
	"golang.org/x/term"
)

func guidedFlags(names ...string) []cli.Flag {
	list := []cli.Flag{flags.AdminCert, flags.AdminKey, flags.AdminPasswordFile, flags.AdminSubject, flags.AdminProvisioner, flags.CaURL, flags.Root, flags.Context}
	for _, n := range names {
		list = append(list, cli.StringSliceFlag{Name: n, EnvVar: step.IgnoreEnvVar, Usage: "Supply one explicit value for " + n})
	}
	return list
}

func issuerGuidedCommand(name string) cli.Command {
	var args []string
	switch name {
	case "plan":
		args = []string{"name", "action", "provisioner", "population", "from", "to", "key-alias", "key-type", "anchor-name", "subject", "distribution-point", "parent-max-age", "retain", "certificates", "commitments", "publication", "csr-out", "same-dn"}
	case "show":
		args = []string{"plan", "csr-out"}
	case "apply":
		args = []string{"plan", "approve", "transfer"}
	}
	return cli.Command{Name: name, Usage: "manage an issuer plan on the running authority", Flags: guidedFlags(args...), Action: command.ActionFunc(func(ctx *cli.Context) error { return guidedAction(ctx, name, args) })}
}

func issuerImportCommand() cli.Command {
	cmd := issuerLocalCommand("import", "import a reviewed chain into a live plan or archive a chain offline", "<chain.pem>", issuerImportAction,
		cli.StringFlag{Name: "generation", EnvVar: step.IgnoreEnvVar, Usage: "Offline issuer generation UUID"}, cli.StringFlag{Name: "key-ref", EnvVar: step.IgnoreEnvVar, Usage: "Offline signer reference"}, cli.StringFlag{Name: "anchor", EnvVar: step.IgnoreEnvVar, Usage: "Offline anchor fingerprint"})
	args := []string{"plan", "chain", "parent-crl", "continuity"}
	cmd.Flags = append(cmd.Flags, guidedFlags(args...)...)
	cmd.UsageText = "bigfoot ca issuer import --plan <name> --chain <file> --parent-crl <file> [admin flags] | <chain.pem> --offline [local flags]"
	cmd.Description = "Guided import sends public certificates and CRL contents over the authenticated administration API. The positional form is strictly offline."
	cmd.Action = command.ActionFunc(func(ctx *cli.Context) error {
		if ctx.IsSet("plan") || ctx.IsSet("chain") || ctx.IsSet("parent-crl") || ctx.IsSet("continuity") {
			for _, name := range []string{"registry-dir", "registry-config", "offline", "generation", "key-ref", "anchor", "json"} {
				if ctx.IsSet(name) {
					return errors.New("cannot mix offline and guided issuer flags")
				}
			}
			return guidedAction(ctx, "import", args)
		}
		return issuerImportAction(ctx)
	})
	return cmd
}

func guidedValues(ctx *cli.Context, names []string) (map[string]string, error) {
	if ctx.NArg() != 0 {
		return nil, errors.New("unexpected positional parameter")
	}
	v := map[string]string{}
	for _, name := range names {
		if !ctx.IsSet(name) {
			continue
		}
		vals := ctx.StringSlice(name)
		if len(vals) != 1 || vals[0] == "" {
			return nil, fmt.Errorf("supply --%s once", name)
		}
		v[name] = vals[0]
	}
	return v, nil
}

func guidedAction(ctx *cli.Context, action string, names []string) error {
	v, err := guidedValues(ctx, names)
	if err != nil {
		return err
	}
	client, err := cautils.NewAdminClient(ctx)
	if err != nil {
		return err
	}
	op, stop := cautils.AdminCommandContext()
	defer stop()
	var view *authority.IssuerPlanView
	if action == "plan" {
		in := authority.IssuerPlanRequest{Name: v["name"], Action: v["action"], Provisioner: v["provisioner"], Population: v["population"], From: v["from"], To: v["to"], Root: v["anchor-name"], KeyAlias: v["key-alias"], KeyType: v["key-type"], Subject: v["subject"], DistributionPoint: v["distribution-point"], Retain: v["retain"], Certificates: v["certificates"], Commitments: v["commitments"], Publication: v["publication"]}
		if flag := v["same-dn"]; flag != "" {
			if flag != "true" {
				return errors.New("expected --same-dn=true")
			}
			in.SameDN = true
		}
		if n := v["parent-max-age"]; n != "" {
			in.ParentMaxAge, err = strconv.ParseUint(n, 10, 63)
			if err != nil {
				return err
			}
		}
		view, err = client.CreateIssuerPlanWithContext(op, in)
	} else {
		view, err = client.GetIssuerPlanWithContext(op, v["plan"])
		if err != nil {
			return err
		}
		var evidence []byte
		if file := v[map[string]string{"import": "continuity", "apply": "transfer"}[action]]; file != "" {
			limit := int64(authority.IssuerPlanImportLimit)
			if action == "apply" {
				limit = authority.IssuerPlanApplyLimit
			}
			evidence, err = issuerReadFile(file, limit)
			if err != nil || len(evidence) == 0 {
				return errors.New("cannot read continuity evidence")
			}
		}
		switch action {
		case "import":
			chain, e := issuerReadCertificates(v["chain"], composite.MaxTransportCertificates)
			if e != nil {
				return e
			}
			crl, e := issuerReadFile(v["parent-crl"], 2*composite.MaxCompositeCRLDERBytes)
			if e != nil {
				return e
			}
			if bytes.HasPrefix(crl, []byte("-----BEGIN X509 CRL-----")) {
				b, rest := pem.Decode(crl)
				if b == nil || b.Type != "X509 CRL" || len(b.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 || bytes.Count(crl, []byte("-----BEGIN")) != 1 {
					return errors.New("expected one parent CRL")
				}
				crl = b.Bytes
			}
			view, err = client.ImportIssuerPlanWithContext(op, view.ID, authority.IssuerPlanImport{Name: view.Name, Version: view.Version, Chain: chain, ParentCRL: crl, Continuity: evidence})
		case "apply":
			if view.Fingerprint == "" || view.State == "stale" {
				return errors.New("plan not ready for approval")
			}
			approved := v["approve"]
			if approved == "" {
				if !term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stderr.Fd())) {
					return errors.New("explicit --approve fingerprint required")
				}
				review, e := json.MarshalIndent(view, "", "  ")
				if e != nil {
					return e
				}
				if _, e = fmt.Fprintln(os.Stderr, string(review)); e != nil {
					return e
				}
				ok, e := ui.PromptYesNo("Approve this exact revision " + view.Fingerprint + "?")
				if e != nil || !ok {
					return errors.New("approval cancelled")
				}
				approved = view.Fingerprint
			}
			if approved != view.Fingerprint {
				return errors.New("approval does not match reviewed plan")
			}
			view, err = client.ApplyIssuerPlanWithContext(op, view.ID, authority.IssuerPlanApproval{Name: view.Name, Version: view.Version, Fingerprint: approved, Transfer: evidence})
		}
	}
	if err != nil {
		return err
	}
	if path := v["csr-out"]; path != "" {
		if len(view.CSR) == 0 {
			return errors.New("this plan has no CSR")
		}
		f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			return e
		}
		if e = errors.Join(pem.Encode(f, &pem.Block{Type: "CERTIFICATE REQUEST", Bytes: view.CSR}), f.Close()); e != nil {
			return e
		}
	}
	if err = json.NewEncoder(ctx.App.Writer).Encode(view); err != nil {
		return err
	}
	if action == "apply" && view.State == "waiting-replicas" {
		return errors.New("issuer plan is waiting for replicas, no activation confirmed")
	}
	return nil
}

func issuerDeclareCommand() cli.Command {
	args := []string{"socket", "alias", "anchor-file", "fingerprint", "store", "key", "password-file", "public-key", "manager", "second", "generate"}
	var list []cli.Flag
	for _, n := range args {
		list = append(list, cli.StringSliceFlag{Name: n, EnvVar: step.IgnoreEnvVar, Usage: "Operator-only " + n})
	}
	return cli.Command{Name: "declare", Usage: "pin an anchor or declare a signer on the local service", Flags: list, Action: command.ActionFunc(func(ctx *cli.Context) error {
		v, err := guidedValues(ctx, args)
		if err != nil {
			return err
		}
		in := sdk.IssuerLocalDeclaration{Alias: v["alias"], AnchorFile: v["anchor-file"], Fingerprint: v["fingerprint"], PublicKeyFile: v["public-key"], Generate: v["generate"]}
		key := &sdk.IssuerFileKey{Reference: v["key"], PasswordFile: v["password-file"]}
		switch v["store"] {
		case "":
			if in.AnchorFile == "" || v["key"] != "" || v["password-file"] != "" {
				return errors.New("select --store")
			}
		case "file":
			in.Source = &sdk.IssuerSourceFile{Local: key}
		case "softkms":
			in.Source = &sdk.IssuerSourceFile{Software: key}
		case "pkcs11":
			if v["password-file"] != "" {
				return errors.New("use the locally configured token manager")
			}
			in.Source = &sdk.IssuerSourceFile{Token: &sdk.IssuerTokenKey{Manager: v["manager"], Primary: v["key"], Second: v["second"]}}
		default:
			return errors.New("unsupported issuer source")
		}
		if v["store"] != "pkcs11" && (v["second"] != "" || v["manager"] != "") {
			return errors.New("unexpected token options")
		}
		op, stop := cautils.AdminCommandContext()
		defer stop()
		ref, err := sdk.DeclareIssuerLocal(op, v["socket"], in)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(ctx.App.Writer, ref)
		return err
	})}
}
