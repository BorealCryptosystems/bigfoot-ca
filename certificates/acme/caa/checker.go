// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package caa checks DNS Certification Authority Authorization records for
// ACME issuance under an explicitly configured resolver.
package caa

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/miekg/dns"
)

const (
	maxAliases     = 8
	maxDNSChecks   = 128
	lookupDeadline = 10 * time.Second
)

// Checker verifies one DNS identifier against the RFC 8659 relevant RRset.
// An empty set of identities disables the check for private PKI use.
type Checker struct {
	Address string
	lookup  func(context.Context, string) ([]*dns.CAA, string, error)
}

// NewChecker binds all CAA queries to one explicit DNS server address.
func NewChecker(address string) *Checker {
	return &Checker{Address: address}
}

// Check verifies one DNS identifier. The wildcard marker changes the
// applicable CAA property but is stripped for RRset discovery.
func (c *Checker) Check(ctx context.Context, identifier string,
	identities []string) error {
	if len(identities) == 0 {
		return nil
	}
	if c == nil || c.Address == "" || ctx == nil {
		return errors.New("CAA resolver is unavailable")
	}
	name := strings.TrimSuffix(strings.ToLower(identifier), ".")
	wildcard := strings.HasPrefix(name, "*.")
	name = strings.TrimPrefix(name, "*.")
	if _, valid := dns.IsDomainName(name); !valid || strings.Contains(name, "*") {
		return errors.New("invalid CAA DNS identifier")
	}
	for _, identity := range identities {
		if !validIssuerDomain(strings.TrimSuffix(identity, ".")) {
			return errors.New("invalid CAA issuer identity")
		}
	}
	ctx, cancel := context.WithTimeout(ctx, lookupDeadline)
	defer cancel()
	checks := 0
	for name != "" {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("CAA lookup cancelled: %w", err)
		}
		checks++
		if checks > maxDNSChecks {
			return errors.New("CAA lookup limit exceeded")
		}
		records, err := c.relevantAt(ctx, dns.Fqdn(name))
		if err != nil {
			return err
		}
		if len(records) != 0 {
			return authorize(records, identities, wildcard)
		}
		_, parent, found := strings.Cut(name, ".")
		if !found {
			break
		}
		name = parent
	}
	return nil
}

func (c *Checker) relevantAt(ctx context.Context, name string) ([]*dns.CAA, error) {
	seen := make(map[string]struct{}, maxAliases+1)
	for aliases := 0; aliases <= maxAliases; aliases++ {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("CAA lookup cancelled: %w", err)
		}
		if _, repeated := seen[name]; repeated {
			return nil, errors.New("CAA alias loop")
		}
		seen[name] = struct{}{}
		lookup := c.lookup
		if lookup == nil {
			lookup = c.query
		}
		records, alias, err := lookup(ctx, name)
		if err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("CAA lookup cancelled: %w", err)
		}
		if alias == "" {
			return records, nil
		}
		if len(records) != 0 {
			return nil, errors.New("CAA response mixes alias and records")
		}
		if _, valid := dns.IsDomainName(alias); !valid {
			return nil, errors.New("invalid CAA alias")
		}
		name = dns.Fqdn(strings.ToLower(alias))
	}
	return nil, errors.New("CAA alias limit exceeded")
}

func (c *Checker) query(ctx context.Context, name string) ([]*dns.CAA, string, error) {
	message := new(dns.Msg)
	message.SetQuestion(name, dns.TypeCAA)
	message.RecursionDesired = true
	client := &dns.Client{Net: "udp", UDPSize: 1232, Timeout: 3 * time.Second}
	response, _, err := client.ExchangeContext(ctx, message, c.Address)
	if err != nil {
		return nil, "", fmt.Errorf("CAA DNS query failed: %w", err)
	}
	if response == nil {
		return nil, "", errors.New("CAA DNS response is absent")
	}
	if response.Truncated {
		client.Net = "tcp"
		response, _, err = client.ExchangeContext(ctx, message, c.Address)
		if err != nil || response == nil || response.Truncated {
			return nil, "", errors.New("CAA DNS TCP retry failed")
		}
	}
	return parseCAAResponse(response, name)
}

func parseCAAResponse(response *dns.Msg, name string) ([]*dns.CAA, string, error) {
	if response == nil || !response.Response || response.Opcode != dns.OpcodeQuery ||
		len(response.Question) != 1 ||
		response.Question[0].Qtype != dns.TypeCAA ||
		response.Question[0].Qclass != dns.ClassINET ||
		!strings.EqualFold(response.Question[0].Name, name) {
		return nil, "", errors.New("CAA DNS response does not match query")
	}
	if response.Rcode == dns.RcodeNameError {
		// A queried name cannot both be absent and own a CAA RR. Treat a
		// contradictory answer as indeterminate, not as permission to climb
		// to a less restrictive parent RRset.
		for _, answer := range response.Answer {
			if answer.Header().Rrtype == dns.TypeCAA &&
				strings.EqualFold(answer.Header().Name, name) {
				return nil, "", errors.New("CAA DNS response contradicts NXDOMAIN")
			}
		}
		return nil, "", nil
	}
	if response.Rcode != dns.RcodeSuccess {
		return nil, "", errors.New("CAA DNS response is indeterminate")
	}
	var records []*dns.CAA
	var alias string
	for _, answer := range response.Answer {
		if !strings.EqualFold(answer.Header().Name, name) {
			continue
		}
		if answer.Header().Class != dns.ClassINET {
			return nil, "", errors.New("CAA DNS answer has invalid class")
		}
		switch rr := answer.(type) {
		case *dns.CAA:
			if rr.Hdr.Rrtype != dns.TypeCAA || !validCAATag(rr.Tag) {
				return nil, "", errors.New("CAA DNS answer has invalid property tag")
			}
			records = append(records, rr)
		case *dns.CNAME:
			if rr.Hdr.Rrtype != dns.TypeCNAME {
				return nil, "", errors.New("CAA DNS alias has invalid type")
			}
			if alias != "" && !strings.EqualFold(alias, rr.Target) {
				return nil, "", errors.New("CAA response has conflicting aliases")
			}
			alias = rr.Target
		default:
			return nil, "", errors.New("CAA DNS answer has unexpected type")
		}
	}
	return records, alias, nil
}

func validCAATag(tag string) bool {
	if len(tag) == 0 || len(tag) > 255 {
		return false
	}
	for i := 0; i < len(tag); i++ {
		c := tag[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			c >= '0' && c <= '9' {
			continue
		}
		return false
	}
	return true
}

func authorize(records []*dns.CAA, identities []string, wildcard bool) error {
	for _, record := range records {
		tag := strings.ToLower(record.Tag)
		if record.Flag&128 != 0 && tag != "issue" &&
			tag != "issuewild" && tag != "iodef" {
			return errors.New("unknown critical CAA property")
		}
	}
	property := "issue"
	if wildcard {
		for _, record := range records {
			if strings.EqualFold(record.Tag, "issuewild") {
				property = "issuewild"
				break
			}
		}
	}
	var restricted bool
	var authorized bool
	for _, record := range records {
		tag := strings.ToLower(record.Tag)
		if tag != property {
			continue
		}
		restricted = true
		issuer, params, _ := strings.Cut(record.Value, ";")
		issuer = strings.Trim(issuer, " \t")
		if strings.Trim(params, " \t") != "" {
			return errors.New("unsupported CAA issuer parameter")
		}
		if !validIssuerDomain(issuer) {
			continue
		}
		for _, identity := range identities {
			if strings.EqualFold(strings.TrimSuffix(identity, "."), issuer) {
				authorized = true
			}
		}
	}
	if authorized {
		return nil
	}
	if restricted {
		return errors.New("CAA records do not authorize this issuer")
	}
	return nil
}

// The issuer-domain-name grammar in RFC 8659 §4.2 is narrower than a general
// DNS owner name. In particular, an underscore or control must never turn a
// malformed issue value into authorization.
func validIssuerDomain(name string) bool {
	if name == "" || len(name) > 253 {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 ||
			!issuerLetterOrDigit(label[0]) ||
			!issuerLetterOrDigit(label[len(label)-1]) {
			return false
		}
		for i := 1; i+1 < len(label); i++ {
			if !issuerLetterOrDigit(label[i]) && label[i] != '-' {
				return false
			}
		}
	}
	return true
}

func issuerLetterOrDigit(value byte) bool {
	return value >= 'a' && value <= 'z' ||
		value >= 'A' && value <= 'Z' ||
		value >= '0' && value <= '9'
}
