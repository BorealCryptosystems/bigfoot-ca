// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/google/uuid"
	"github.com/urfave/cli"
)

func keysCommand() cli.Command {
	return cli.Command{
		Name:  "keys",
		Usage: "inspect local CA-key revocation state without invoking a signer",
		Subcommands: cli.Commands{
			keysLocalCommand("inspect-ca", "inspect the exact registered CA key in one certificate", "<certificate.pem>", keysInspectCA),
			keysLocalCommand("ca-revocation", "read an existing local CA-key revocation", "<declaration-id>", keysCARevocation),
		},
	}
}

func keysLocalCommand(name, usage, args string, action func(*cli.Context) error) cli.Command {
	c := issuerLocalCommand(name, usage, args, action)
	c.UsageText = "bigfoot ca keys " + name + " " + args + " --offline --registry-dir <directory> --registry-config <file> [--json]"
	c.Description = `Read a stopped, operator-controlled registry under its local
access permissions. The independently pinned configuration must match the site.
No signer or remote service is used and no revocation is recorded. Inspect-ca
checks the canonical key against the registered CA role, not the authenticity
of the supplied certificate. It is not an authorization to declare compromise.
Ca-revocation reads only local CA-key revocations by their canonical UUID. Missing
is an unknown result, not evidence that no effect occurred. Output excludes
protected attribution and evidence references. Protect retained reports.`
	return c
}

type caKeyInspection struct {
	Authority  string   `json:"authority"`
	Epoch      uint64   `json:"epoch"`
	Revision   uint64   `json:"revision"`
	Key        string   `json:"key"`
	Role       string   `json:"role"`
	KeyVersion uint64   `json:"keyVersion"`
	Blocked    bool     `json:"blocked"`
	Components []string `json:"components"`
}

func keysInspectCA(ctx *cli.Context) error {
	certificates, err := issuerReadCertificates(ctx.Args().First(), 1)
	if err != nil {
		return err
	}
	cert, err := x509.ParseCertificate(certificates[0])
	if err != nil || !cert.BasicConstraintsValid || !cert.IsCA {
		return errors.New("keys: expected one CA certificate")
	}
	key, err := identity.ParseSPKI(cert.RawSubjectPublicKeyInfo)
	if err != nil {
		return errors.New("keys: unsupported CA public key")
	}
	s, _, err := issuerOpen(ctx, 1)
	if err != nil {
		return err
	}
	status, err := s.CAKeyStatus(key)
	if err = errors.Join(err, s.Close()); err != nil {
		return err
	}
	result := caKeyInspection{
		Authority: status.Authority.String(),
		Epoch:     status.Epoch, Revision: status.Revision,
		Key: inventoryHex(status.Key), Role: "ca",
		KeyVersion: status.Version, Blocked: status.Blocked,
		Components: make([]string, 0, len(key.Components())),
	}
	for _, component := range key.Components() {
		result.Components = append(result.Components, inventoryHex(component.Digest()))
	}
	if ctx.Bool("json") {
		return json.NewEncoder(ctx.App.Writer).Encode(result)
	}
	_, err = fmt.Fprintf(ctx.App.Writer, "Authority %s\nEpoch %d\nRevision %d\nRole %s\nKey %s\nKey version %d\nBlocked %t\n",
		result.Authority, result.Epoch, result.Revision, result.Role, result.Key, result.KeyVersion, result.Blocked)
	for _, component := range result.Components {
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(ctx.App.Writer, "Component %s\n", component)
	}
	return err
}

type caRevocationView struct {
	ID         string    `json:"id"`
	Authority  string    `json:"authority"`
	Source     string    `json:"source"`
	Epoch      uint64    `json:"epoch"`
	Revision   uint64    `json:"revision"`
	Key        string    `json:"key"`
	Component  string    `json:"component,omitempty"`
	KeyVersion uint64    `json:"keyVersion"`
	Version    uint64    `json:"version"`
	At         time.Time `json:"at"`
}

func keysCARevocation(ctx *cli.Context) error {
	id, err := uuid.Parse(ctx.Args().First())
	if err != nil || id == uuid.Nil || id.String() != ctx.Args().First() {
		return errors.New("keys: expected a canonical nonzero declaration UUID")
	}
	s, _, err := issuerOpen(ctx, 1)
	if err != nil {
		return err
	}
	record, err := s.Compromise(registry.CompromiseRef{Source: registry.LocalCACompromise, ID: id})
	if err = errors.Join(err, s.Close()); err != nil {
		return err
	}
	d := record.Declaration
	result := caRevocationView{
		ID: id.String(), Authority: d.Authority.String(), Source: string(record.Ref.Source),
		Epoch: d.Epoch, Revision: d.Revision, Key: inventoryHex(d.Key),
		KeyVersion: d.KeyVersion, Version: record.Version, At: d.At,
	}
	if d.Component != (registry.Digest{}) {
		result.Component = inventoryHex(d.Component)
	}
	if ctx.Bool("json") {
		return json.NewEncoder(ctx.App.Writer).Encode(result)
	}
	_, err = fmt.Fprintf(ctx.App.Writer, "Local CA-key revocation %s\nAuthority %s\nSource %s\nEpoch %d\nRevision %d\nKey %s\nPrior key version %d\nKey-block version %d\nRecorded %s\n",
		result.ID, result.Authority, result.Source, result.Epoch, result.Revision, result.Key,
		result.KeyVersion, result.Version, result.At.Format(time.RFC3339Nano))
	if err == nil && result.Component != "" {
		_, err = fmt.Fprintf(ctx.App.Writer, "Component %s\n", result.Component)
	}
	return err
}
