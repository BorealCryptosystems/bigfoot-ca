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

func revokeLocalCAKey(ctx *cli.Context) error {
	for _, name := range ctx.FlagNames() {
		if !ctx.IsSet(name) {
			continue
		}
		switch name {
		case "offline", "local-ca-key", "registry-dir", "registry-config", "operation-id",
			"reasonCode", "actor-digest", "proof-digest", "compromised-component", "json":
		default:
			return fmt.Errorf("--%s is incompatible with local CA-key revocation", name)
		}
	}
	reason, err := ReasonCodeToNum(ctx.String("reasonCode"))
	if err != nil || reason != 2 {
		return errors.New("local CA-key revocation requires --reasonCode CACompromise")
	}
	id, err := uuid.Parse(ctx.String("operation-id"))
	if err != nil || id == uuid.Nil || id.String() != ctx.String("operation-id") {
		return errors.New("local CA-key revocation requires a canonical nonzero operation UUID")
	}
	actor, err := issuerParseDigest(ctx.String("actor-digest"))
	if err != nil {
		return err
	}
	proof, err := issuerParseDigest(ctx.String("proof-digest"))
	if err != nil {
		return err
	}
	var component registry.Digest
	if ctx.IsSet("compromised-component") {
		component, err = issuerParseDigest(ctx.String("compromised-component"))
		if err != nil {
			return err
		}
	}
	certs, err := issuerReadCertificates(ctx.String("local-ca-key"), 1)
	if err != nil {
		return err
	}
	cert, err := x509.ParseCertificate(certs[0])
	if err != nil || !cert.BasicConstraintsValid || !cert.IsCA {
		return errors.New("local CA-key revocation requires one CA certificate")
	}
	key, err := identity.ParseSPKI(cert.RawSubjectPublicKeyInfo)
	if err != nil {
		return errors.New("unsupported CA public key")
	}
	store, _, err := issuerOpen(ctx, 0)
	if err != nil {
		return err
	}
	status, err := store.CAKeyStatus(key)
	if err != nil {
		return errors.Join(err, store.Close())
	}
	request := registry.RevocationRequest{
		CAKey: &registry.CAKeyRevocation{
			ID:      id,
			SPKI:    key.RawDER(),
			Key:     status.Key,
			Version: status.Version,
		},
		Authority: status.Authority,
		Epoch:     status.Epoch,
		Revision:  status.Revision,
		Reason:    2,
		At:        time.Now().UTC().Truncate(time.Second),
		Actor:     actor,
		Proof:     proof,
		Component: component,
	}
	err = store.RecordRevocation(request)
	if err = errors.Join(err, store.Close()); err != nil {
		return fmt.Errorf("local CA-key revocation not confirmed; read ca keys ca-revocation %s before any further action: %w", id, err)
	}
	result := struct {
		Operation        string `json:"operation"`
		Authority        string `json:"authority"`
		Key              string `json:"key"`
		LocalBlocked     bool   `json:"localBlocked"`
		ParentRevocation string `json:"parentRevocation"`
	}{id.String(), status.Authority.String(), inventoryHex(status.Key), true, "not-requested"}
	if ctx.Bool("json") {
		err = json.NewEncoder(ctx.App.Writer).Encode(result)
	} else {
		_, err = fmt.Fprintf(ctx.App.Writer, "Local CA key blocked: %s\nOperation %s\nParent certificate revocation not requested.\n", result.Key, result.Operation)
	}
	if err != nil {
		return fmt.Errorf("local key block recorded but output failed; read ca keys ca-revocation %s: %w", id, err)
	}
	return nil
}
