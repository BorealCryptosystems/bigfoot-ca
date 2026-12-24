// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package cautils

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"
)

func checkChallengeFlags(ctx *cli.Context) error {
	choice := ctx.String("acme-challenge")
	switch choice {
	case "":
		if ctx.IsSet("acme-challenge") {
			return errors.New("empty ACME challenge type")
		}
	case "auto", "http-01", "dns-01", "tls-alpn-01":
	default:
		return errors.New("unsupported ACME identity challenge type")
	}
	if ctx.String("attestation-uri") != "" && (ctx.IsSet("acme-challenge") || ctx.IsSet("tls-alpn-listen")) {
		return errors.New("device attestation cannot use an ACME identity challenge")
	}
	if ctx.IsSet("webroot") && ctx.String("webroot") == "" || ctx.IsSet("http-listen") && ctx.String("http-listen") == "" || ctx.IsSet("tls-alpn-listen") && ctx.String("tls-alpn-listen") == "" {
		return errors.New("empty ACME listener or webroot")
	}
	if ctx.String("webroot") != "" && (ctx.Bool("standalone") || ctx.IsSet("http-listen")) {
		return errors.New("ACME webroot cannot use a standalone listener")
	}
	if ctx.IsSet("tls-alpn-listen") && (ctx.String("webroot") != "" || ctx.IsSet("http-listen") || choice == "http-01" || choice == "dns-01") {
		return errors.New("TLS-ALPN listener conflicts with selected challenge")
	}
	if choice == "dns-01" && ctx.Bool("standalone") || (choice == "dns-01" || choice == "tls-alpn-01") && (ctx.IsSet("http-listen") || ctx.String("webroot") != "") {
		return errors.New("incompatible ACME validation mode")
	}
	return nil
}

func checkChallengeIdentifiers(ctx *cli.Context, dns []string, ips []net.IP) error {
	if err := checkChallengeFlags(ctx); err != nil {
		return err
	}
	if len(ips) > 0 && ctx.String("acme-challenge") == "dns-01" {
		return errors.New("IP identifiers do not support DNS-01")
	}
	for _, name := range dns {
		if err := checkChallengeDNS(name); err != nil {
			return err
		}
		if strings.HasPrefix(name, "*.") && len(identityPreferences(ctx, true, false)) == 0 {
			return errors.New("wildcard ACME identifiers require DNS-01")
		}
	}
	return nil
}

func checkChallengeDNS(name string) error {
	domain := strings.TrimPrefix(name, "*.")
	canonical, err := x509util.SanitizeName(domain)
	if err != nil || domain == "" || !strings.EqualFold(domain, canonical) || strings.Contains(domain, "*") || strings.HasSuffix(domain, ".") || net.ParseIP(domain) != nil {
		return errors.New("invalid ACME DNS identifier, use a DNS A-label without a trailing dot")
	}
	return nil
}

// Honor explicit selection and listener constraints. Auto chooses an
// advertised method once. Never activate a second challenge after an error.
func identityPreferences(ctx *cli.Context, wildcard, ip bool) []acme.ChallengeType {
	selected := acme.ChallengeType(ctx.String("acme-challenge"))
	if selected == "auto" {
		selected = ""
	}
	if ctx.IsSet("tls-alpn-listen") {
		selected = acme.TLSALPN01
	}
	if ctx.IsSet("http-listen") || ctx.String("webroot") != "" {
		selected = acme.HTTP01
	}
	var choices []acme.ChallengeType
	for _, typ := range []acme.ChallengeType{acme.HTTP01, acme.TLSALPN01, acme.DNS01} {
		if selected != "" && selected != typ || wildcard && typ != acme.DNS01 || typ == acme.DNS01 && (ip || ctx.Bool("standalone")) {
			continue
		}
		choices = append(choices, typ)
	}
	return choices
}

func selectIdentityChallenge(ctx *cli.Context, az *acme.Authorization) (*acme.Challenge, error) {
	if az == nil || az.Status != acme.StatusPending || az.Identifier.Type != acme.DNS && az.Identifier.Type != acme.IP {
		return nil, errors.New("invalid ACME identity authorization")
	}
	for _, typ := range identityPreferences(ctx, az.Wildcard, az.Identifier.Type == acme.IP) {
		var selected *acme.Challenge
		for _, ch := range az.Challenges {
			if ch == nil || ch.Type != typ {
				continue
			}
			if selected != nil || ch.Status != acme.StatusPending || ch.URL == "" || !validSLHACMEToken(ch.Token) {
				return nil, errors.New("ambiguous or malformed ACME identity challenge")
			}
			selected = ch
		}
		if selected != nil {
			return selected, nil
		}
	}
	return nil, errors.New("no compatible ACME identity challenge was offered")
}

type identityChallenge struct {
	name      string
	challenge *acme.Challenge
}

// Inspect the complete set before creating files, opening a listener or
// answering the possession challenge. A wildcard authorization carries
// the base DNS name and a separate wildcard marker in RFC 8555 section 7.1.4.
func authorizeIdentitiesContext(operation context.Context, ctx *cli.Context, client *ca.ACMEClient,
	order *acme.Order, requested []acme.Identifier, prove func(*acme.Challenge) error,
) error {
	if err := operation.Err(); err != nil {
		return err
	}
	if err := checkChallengeFlags(ctx); err != nil {
		return err
	}
	if order == nil || len(requested) == 0 || len(requested) != len(order.AuthorizationURLs) {
		return errors.New("unexpected ACME authorization count")
	}
	pending := make(map[acme.Identifier]bool, len(requested))
	for _, id := range requested {
		if pending[id] {
			return errors.New("duplicate ACME identifier")
		}
		pending[id] = true
		switch id.Type {
		case acme.DNS:
			if err := checkChallengeDNS(id.Value); err != nil {
				return err
			}
		case acme.IP:
			if net.ParseIP(id.Value) == nil {
				return errors.New("invalid ACME IP identifier")
			}
		case acme.PoP:
			if prove == nil || id.Value != "" {
				return errors.New("unexpected ACME PoP identifier")
			}
		default:
			return errors.New("unsupported ACME identity type")
		}
	}
	var proof *acme.Challenge
	var work []identityChallenge
	for _, endpoint := range order.AuthorizationURLs {
		az, err := client.GetAuthzContext(operation, endpoint)
		if err != nil {
			return err
		}
		if az == nil || az.Wildcard && az.Identifier.Type != acme.DNS || strings.Contains(az.Identifier.Value, "*") {
			return errors.New("invalid ACME authorization identifier")
		}
		id := az.Identifier
		if az.Wildcard {
			id.Value = "*." + id.Value
		}
		if !pending[id] {
			return errors.New("unexpected ACME authorization")
		}
		delete(pending, id)
		if id.Type == acme.PoP {
			if proof != nil || az.Status != acme.StatusPending || len(az.Challenges) != 1 || az.Challenges[0] == nil || az.Challenges[0].Type != acme.POP01 {
				return errors.New("invalid ACME PoP authorization")
			}
			proof = az.Challenges[0]
			continue
		}
		if az.Status == acme.StatusValid {
			continue
		}
		ch, err := selectIdentityChallenge(ctx, az)
		if err != nil {
			return err
		}
		work = append(work, identityChallenge{name: az.Identifier.Value, challenge: ch})
	}
	if len(pending) != 0 || (prove != nil) != (proof != nil) {
		return errors.New("incomplete ACME authorization set")
	}
	for _, item := range work {
		if err := item.solve(operation, ctx, client); err != nil {
			return err
		}
	}
	if proof != nil {
		return prove(proof)
	}
	return nil
}

func (item identityChallenge) solve(operation context.Context, ctx *cli.Context, client *ca.ACMEClient) error {
	if err := operation.Err(); err != nil {
		return err
	}
	ch := item.challenge
	if ch.Type == acme.HTTP01 {
		return validateHTTPChallenge(operation, ctx, client, ch, item.name)
	}
	answer, err := acme.KeyAuthorization(ch.Token, client.Key)
	if err != nil {
		return err
	}
	digest := sha256.Sum256([]byte(answer))
	if ch.Type == acme.TLSALPN01 {
		return validateTLSALPN(ctx.String("tls-alpn-listen"), item.name, digest, func() error { return activateIdentity(operation, client, ch) })
	}
	if ch.Type != acme.DNS01 {
		return errors.New("unsupported ACME identity challenge")
	}
	record := "_acme-challenge." + item.name + "."
	txt := base64.RawURLEncoding.EncodeToString(digest[:])
	if _, err := fmt.Fprintf(os.Stderr, "Publish TXT %s %s\nType yes when visible to the CA. Remove only that TXT value after validation.\n", record, txt); err != nil {
		return err
	}
	// Read only through the confirmation delimiter, without consuming
	// another challenge's confirmation from a pipe.
	if err := confirmDNS(os.Stdin); err != nil {
		return err
	}
	return activateIdentity(operation, client, ch)
}

func confirmDNS(input io.Reader) error {
	var line strings.Builder
	for range 5 {
		var next [1]byte
		if _, err := io.ReadFull(input, next[:]); err != nil {
			break
		}
		if next[0] == '\n' {
			if strings.TrimSuffix(line.String(), "\r") == "yes" {
				return nil
			}
			break
		}
		line.WriteByte(next[0])
	}
	return errors.New("manual DNS-01 confirmation required")
}

func activateIdentity(operation context.Context, client *ca.ACMEClient, ch *acme.Challenge) error {
	if err := client.ValidateChallengeContext(operation, ch.URL); err != nil {
		return fmt.Errorf("ACME identity challenge activation failed: %w", err)
	}
	if err := getChallengeStatusContext(operation, client, ch, 5*time.Second); err != nil {
		return fmt.Errorf("ACME identity challenge validation was not confirmed: %w", err)
	}
	return nil
}
