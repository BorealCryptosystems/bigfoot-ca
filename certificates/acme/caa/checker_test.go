// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package caa

import (
	"context"
	"errors"
	"testing"

	"github.com/miekg/dns"
)

func TestCheckerCAARelevantSetAndPolicy(t *testing.T) {
	for _, test := range []struct {
		name      string
		qname     string
		wildcard  bool
		responses map[string][]*dns.CAA
		wantError bool
	}{
		{
			name: "no applicable CAA", qname: "www.example.test",
		},
		{
			name: "parent permits", qname: "www.example.test",
			responses: map[string][]*dns.CAA{
				"example.test.": {{Tag: "issue", Value: "ca.example"}},
			},
		},
		{
			name: "parent denies", qname: "www.example.test", wantError: true,
			responses: map[string][]*dns.CAA{
				"example.test.": {{Tag: "issue", Value: "other.example"}},
			},
		},
		{
			name: "wildcard issuewild overrides issue", qname: "*.example.test", wantError: true,
			responses: map[string][]*dns.CAA{
				"example.test.": {
					{Tag: "issue", Value: "ca.example"},
					{Tag: "issuewild", Value: "other.example"},
				},
			},
		},
		{
			name: "unknown critical", qname: "www.example.test", wantError: true,
			responses: map[string][]*dns.CAA{
				"example.test.": {{Flag: 128, Tag: "future", Value: "policy"}},
			},
		},
		{
			name: "critical after authorization", qname: "www.example.test", wantError: true,
			responses: map[string][]*dns.CAA{
				"example.test.": {
					{Tag: "issue", Value: "ca.example"},
					{Flag: 128, Tag: "future", Value: "policy"},
				},
			},
		},
		{
			name: "critical before authorization", qname: "www.example.test", wantError: true,
			responses: map[string][]*dns.CAA{
				"example.test.": {
					{Flag: 128, Tag: "future", Value: "policy"},
					{Tag: "issue", Value: "ca.example"},
				},
			},
		},
		{
			name: "unsupported parameter", qname: "www.example.test", wantError: true,
			responses: map[string][]*dns.CAA{
				"example.test.": {{Tag: "issue", Value: "ca.example; accounturi=https://example.test/a"}},
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			checker := &Checker{Address: "192.0.2.53:53"}
			checker.lookup = func(_ context.Context, name string) ([]*dns.CAA, string, error) {
				return test.responses[name], "", nil
			}
			err := checker.Check(context.Background(), test.qname, []string{"ca.example"})
			if (err != nil) != test.wantError {
				t.Fatalf("Check() error = %v, wantError = %t", err, test.wantError)
			}
		})
	}
}

func TestCheckerCAARejectsUncertainResolution(t *testing.T) {
	checker := &Checker{Address: "192.0.2.53:53"}
	checker.lookup = func(context.Context, string) ([]*dns.CAA, string, error) {
		return nil, "", errors.New("resolver unavailable")
	}
	if err := checker.Check(context.Background(), "example.test", []string{"ca.example"}); err == nil {
		t.Fatal("accepted indeterminate CAA lookup")
	}
	if err := (*Checker)(nil).Check(context.Background(), "example.test", nil); err != nil {
		t.Fatalf("disabled CAA must preserve private PKI behavior: %v", err)
	}
}

func TestCheckerCAAAliasLoop(t *testing.T) {
	checker := &Checker{Address: "192.0.2.53:53"}
	checker.lookup = func(_ context.Context, name string) ([]*dns.CAA, string, error) {
		if name == "a.example.test." {
			return nil, "b.example.test.", nil
		}
		return nil, "a.example.test.", nil
	}
	if err := checker.Check(context.Background(), "a.example.test", []string{"ca.example"}); err == nil {
		t.Fatal("accepted CAA alias loop")
	}
}

func TestParseCAAResponseRejectsWrongQuestionOrDirection(t *testing.T) {
	name := "example.test."
	valid := new(dns.Msg)
	valid.SetQuestion(name, dns.TypeCAA)
	valid.Response = true
	valid.Answer = []dns.RR{&dns.CAA{
		Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeCAA, Class: dns.ClassINET},
		Tag: "issue", Value: "ca.example",
	}}
	if records, _, err := parseCAAResponse(valid, name); err != nil || len(records) != 1 {
		t.Fatalf("valid response rejected: %v", err)
	}
	for _, mutate := range []func(*dns.Msg){
		func(m *dns.Msg) { m.Response = false },
		func(m *dns.Msg) { m.Opcode = dns.OpcodeUpdate },
		func(m *dns.Msg) { m.Question[0].Qclass = dns.ClassCHAOS },
		func(m *dns.Msg) { m.Question[0].Name = "other.test." },
		func(m *dns.Msg) { m.Answer[0].Header().Class = dns.ClassCHAOS },
		func(m *dns.Msg) { m.Answer[0].Header().Rrtype = dns.TypeA },
	} {
		candidate := valid.Copy()
		mutate(candidate)
		if _, _, err := parseCAAResponse(candidate, name); err == nil {
			t.Fatal("malformed CAA response accepted")
		}
	}
	alias := valid.Copy()
	alias.Answer = []dns.RR{&dns.CNAME{
		Hdr: dns.RR_Header{
			Name: name, Rrtype: dns.TypeCNAME, Class: dns.ClassCHAOS,
		},
		Target: "alias.example.test.",
	}}
	if _, _, err := parseCAAResponse(alias, name); err == nil {
		t.Fatal("non-IN CAA alias accepted")
	}
}
